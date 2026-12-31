'use strict';

(() => {
  const N8N_WEBHOOK_URL = 'https://athar-agent-01.app.n8n.cloud/webhook/sitecheck-agent';
  const N8N_TIMEOUT_MS = 60_000;
  const STORAGE_KEY = 'sitecheck_passive_history_v2';
  const MAX_HISTORY = 15;

  // Mode Tabs
  const tabs = Array.from(document.querySelectorAll('.mode-tab'));
  const panels = Array.from(document.querySelectorAll('.tab-panel'));

  // Forms & Inputs
  const singleForm = document.getElementById('audit-form');
  const urlInput = document.getElementById('site-url');
  const auditBtn = document.getElementById('audit-btn');

  const discoverForm = document.getElementById('discover-form');
  const nicheInput = document.getElementById('discover-niche');
  const cityInput = document.getElementById('discover-city');
  const limitInput = document.getElementById('discover-limit');
  const discoverBtn = document.getElementById('discover-btn');

  const batchForm = document.getElementById('batch-form');
  const batchTextarea = document.getElementById('batch-urls');
  const batchCountChip = document.getElementById('batch-count');
  const batchBtn = document.getElementById('batch-btn');

  const statusBanner = document.getElementById('status-banner');

  // Single Audit Results
  const resultsSection = document.getElementById('results-section');
  const resultUrlLink = document.getElementById('result-url');
  const resultTimestamp = document.getElementById('result-timestamp');
  const skippedCard = document.getElementById('skipped-card');
  const skippedReason = document.getElementById('skipped-reason');
  const fullResults = document.getElementById('full-results');

  const uiScoreValue = document.getElementById('ui-score-value');
  const uiScoreBadge = document.getElementById('ui-score-badge');
  const uiScoreBar = document.getElementById('ui-score-bar');
  const uiScoreSummary = document.getElementById('ui-score-summary');

  const psiSourceBadge = document.getElementById('psi-source-badge');
  const psiPerf = document.getElementById('psi-perf');
  const psiA11y = document.getElementById('psi-a11y');
  const psiSeo = document.getElementById('psi-seo');
  const psiNote = document.getElementById('psi-note');

  const metricLoadTime = document.getElementById('metric-load-time');
  const metricLoadBadge = document.getElementById('metric-load-badge');
  const metricHttpStatus = document.getElementById('metric-http-status');

  const metricIssueCount = document.getElementById('metric-issue-count');
  const metricIssueBadge = document.getElementById('metric-issue-badge');
  const metricChecksSummary = document.getElementById('metric-checks-summary');

  const metricRobotsStatus = document.getElementById('metric-robots-status');
  const metricRobotsBadge = document.getElementById('metric-robots-badge');
  const metricRobotsRule = document.getElementById('metric-robots-rule');

  const designChecksChip = document.getElementById('design-checks-chip');
  const designChecksList = document.getElementById('design-checks-list');
  const techChecksChip = document.getElementById('tech-checks-chip');
  const techChecksList = document.getElementById('tech-checks-list');

  const designIssuesChip = document.getElementById('design-issues-chip');
  const designIssuesList = document.getElementById('design-issues-list');
  const techIssuesChip = document.getElementById('tech-issues-chip');
  const techIssuesList = document.getElementById('tech-issues-list');

  const emailTextarea = document.getElementById('outreach-email');
  const copyEmailBtn = document.getElementById('copy-email-btn');
  const copyFeedback = document.getElementById('copy-feedback');

  // n8n Leads Section
  const leadsSection = document.getElementById('leads-section');
  const leadsSummaryLabel = document.getElementById('leads-summary-label');
  const leadsEmpty = document.getElementById('leads-empty');
  const leadsGrid = document.getElementById('leads-grid');
  const saveLeadsHistoryBtn = document.getElementById('save-leads-history-btn');
  const exportCsvBtn = document.getElementById('export-csv-btn');

  // History
  const historyEmpty = document.getElementById('history-empty');
  const historyList = document.getElementById('history-list');
  const clearHistoryBtn = document.getElementById('clear-history-btn');

  let memoryHistory = loadHistory();
  let currentLeads = [];
  let currentLeadsMeta = null;

  function loadHistory() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY) : [];
    } catch {
      return [];
    }
  }

  function saveHistory(items) {
    memoryHistory = items.slice(0, MAX_HISTORY);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(memoryHistory));
    } catch {
      // Storage unavailable or full — keep in memory for this session.
    }
  }

  function showStatus(message, tone) {
    statusBanner.hidden = false;
    statusBanner.className = `status-banner is-${tone}`;
    statusBanner.textContent = message;
  }

  function hideStatus() {
    statusBanner.hidden = true;
    statusBanner.textContent = '';
  }

  function setControlsBusy(busy, activeBtn, busyText, idleText) {
    auditBtn.disabled = busy;
    discoverBtn.disabled = busy;
    batchBtn.disabled = busy;
    if (activeBtn) {
      const label = activeBtn.querySelector('.btn-label');
      if (label) label.textContent = busy ? busyText : idleText;
    }
  }

  function formatTimestamp(isoString) {
    if (!isoString) return '';
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  }

  function setBadge(el, text, variant, extraClass = '') {
    el.textContent = text;
    el.className = `badge ${extraClass} badge-${variant}`.trim();
  }

  function ratingMeta(rating, fallbackStatus) {
    if (rating === 'good') return { label: 'Good', variant: 'pass' };
    if (rating === 'polish') return { label: 'Needs Polish', variant: 'warn' };
    if (rating === 'outdated') return { label: 'Outdated', variant: 'error' };
    if (rating === 'na') return { label: 'N/A', variant: 'sky' };
    if (fallbackStatus === 'pass') return { label: 'Good', variant: 'pass' };
    if (fallbackStatus === 'issue') return { label: 'Needs Polish', variant: 'warn' };
    return { label: 'N/A', variant: 'sky' };
  }

  function scoreClass(score) {
    if (typeof score !== 'number') return '';
    if (score >= 80) return 'is-good';
    if (score >= 55) return 'is-polish';
    return 'is-outdated';
  }

  function gradeBadgeVariant(grade, score) {
    const g = String(grade || '').toLowerCase();
    if (g === 'good' || (score !== null && score >= 80)) return 'pass';
    if (g.includes('polish') || (score !== null && score >= 55)) return 'warn';
    return 'error';
  }

  function safeHttpUrl(value) {
    try {
      const parsed = new URL(value);
      return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.href : '#';
    } catch {
      return '#';
    }
  }

  async function copyTextToClipboard(text, fallbackTextarea) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // Fall back to execCommand below.
      }
    }
    if (fallbackTextarea) {
      fallbackTextarea.focus();
      fallbackTextarea.select();
      try {
        return document.execCommand('copy');
      } catch {
        return false;
      }
    }
    return false;
  }

  // ---- Tab Switching (with Arrow key support) ----
  function activateTab(mode) {
    for (const tab of tabs) {
      const active = tab.dataset.mode === mode;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
    }
    for (const panel of panels) {
      panel.hidden = panel.id !== `panel-${mode}`;
    }
    hideStatus();
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => activateTab(tab.dataset.mode));
    tab.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
      event.preventDefault();
      const nextIdx =
        event.key === 'ArrowRight' ? (idx + 1) % tabs.length : (idx - 1 + tabs.length) % tabs.length;
      const nextTab = tabs[nextIdx];
      activateTab(nextTab.dataset.mode);
      nextTab.focus();
    });
  });

  // ---- Batch URL Line Counter ----
  function parseBatchLines() {
    return batchTextarea.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function updateBatchCount() {
    const count = parseBatchLines().length;
    batchCountChip.textContent = `${count} / 10 URLs`;
    batchCountChip.classList.toggle('is-over', count > 10);
  }
  batchTextarea.addEventListener('input', updateBatchCount);
  updateBatchCount();

  // ---- Single URL Audit Rendering ----
  function renderCheckList(targetEl, checks) {
    targetEl.replaceChildren();
    if (!Array.isArray(checks) || checks.length === 0) {
      const li = document.createElement('li');
      li.className = 'check-row';
      li.textContent = 'No checks recorded.';
      targetEl.appendChild(li);
      return;
    }

    for (const check of checks) {
      const li = document.createElement('li');
      li.className = 'check-row';

      const main = document.createElement('div');
      main.className = 'check-main';

      const nameRow = document.createElement('div');
      nameRow.className = 'check-name-row';

      const name = document.createElement('span');
      name.className = 'check-name';
      name.textContent = check.label;
      nameRow.appendChild(name);

      if (check.score) {
        const pts = document.createElement('span');
        pts.className = 'check-points';
        pts.textContent = check.score;
        nameRow.appendChild(pts);
      }

      const detail = document.createElement('span');
      detail.className = 'check-detail';
      detail.textContent = check.detail;

      main.append(nameRow, detail);

      const meta = ratingMeta(check.rating, check.status);
      const badge = document.createElement('span');
      badge.className = `badge badge-${meta.variant}`;
      badge.textContent = meta.label;

      li.append(main, badge);
      targetEl.appendChild(li);
    }
  }

  function renderIssueList(targetEl, issues, emptyMessage) {
    targetEl.replaceChildren();
    if (!Array.isArray(issues) || issues.length === 0) {
      const clearBox = document.createElement('div');
      clearBox.className = 'all-clear-box';
      clearBox.textContent = emptyMessage;
      targetEl.appendChild(clearBox);
      return;
    }

    for (const issue of issues) {
      const card = document.createElement('div');
      const sevClass =
        issue.severity === 'high' ? 'is-high' : issue.severity === 'medium' ? 'is-medium' : '';
      card.className = `issue-item ${sevClass}`.trim();

      const top = document.createElement('div');
      top.className = 'issue-top';

      const category = document.createElement('span');
      category.className = 'issue-category';
      category.textContent = issue.category || 'Hygiene';

      const sevBadge = document.createElement('span');
      if (issue.severity === 'high') {
        sevBadge.className = 'badge badge-error';
        sevBadge.textContent = 'High Impact';
      } else if (issue.severity === 'medium') {
        sevBadge.className = 'badge badge-warn';
        sevBadge.textContent = 'Needs Polish';
      } else {
        sevBadge.className = 'badge badge-sky';
        sevBadge.textContent = 'Minor Win';
      }

      top.append(category, sevBadge);

      const title = document.createElement('h4');
      title.className = 'issue-title';
      title.textContent = issue.title;

      const explanation = document.createElement('p');
      explanation.className = 'issue-explanation';
      explanation.textContent = issue.explanation;

      const rec = document.createElement('p');
      rec.className = 'issue-rec';
      const recLabel = document.createElement('strong');
      recLabel.textContent = 'Fix idea: ';
      rec.append(recLabel, document.createTextNode(issue.recommendation || ''));

      card.append(top, title, explanation, rec);
      targetEl.appendChild(card);
    }
  }

  function applyPsiTile(valueEl, score) {
    const tile = valueEl.closest('.psi-tile');
    valueEl.textContent = typeof score === 'number' ? String(score) : '—';
    tile.className = `psi-tile ${scoreClass(score)}`.trim();
  }

  function renderAuditResult(data) {
    leadsSection.hidden = true;
    resultsSection.hidden = false;
    copyFeedback.textContent = '';

    const displayUrl = data.finalUrl || data.url || '';
    resultUrlLink.textContent = displayUrl;
    resultUrlLink.href = safeHttpUrl(displayUrl);
    resultTimestamp.textContent = formatTimestamp(data.checkedAt);

    if (data.skipped) {
      skippedCard.hidden = false;
      fullResults.hidden = true;
      skippedReason.textContent =
        data.reason || 'Site skipped safely because robots.txt disallowed crawling.';
      emailTextarea.value = '';
      return;
    }

    skippedCard.hidden = true;
    fullResults.hidden = false;

    const uiScore = typeof data.uiScore === 'number' ? data.uiScore : null;
    uiScoreValue.textContent = uiScore !== null ? String(uiScore) : '—';

    const grade = data.uiGrade || (uiScore >= 80 ? 'Good' : uiScore >= 55 ? 'Needs Polish' : 'Outdated');
    const gradeVariant = uiScore >= 80 ? 'pass' : uiScore >= 55 ? 'warn' : 'error';
    setBadge(uiScoreBadge, grade, gradeVariant, 'badge-lg');

    uiScoreBar.style.width = uiScore !== null ? `${Math.max(4, Math.min(100, uiScore))}%` : '0%';
    uiScoreBar.className = `score-bar-fill ${scoreClass(uiScore)}`.trim();

    const designIssues = Array.isArray(data.designIssues) ? data.designIssues : [];
    const technicalIssues = Array.isArray(data.technicalIssues) ? data.technicalIssues : [];
    uiScoreSummary.textContent =
      designIssues.length === 0
        ? 'All passive UI, UX, and conversion signals look strong.'
        : `${designIssues.length} customer-attraction ${
            designIssues.length === 1 ? 'opportunity' : 'opportunities'
          } spotted on the homepage.`;

    const psi = data.pageSpeed;
    if (psi && psi.scores) {
      if (psi.available) {
        setBadge(psiSourceBadge, 'Google Live', 'pass');
        psiNote.textContent = 'Real Lighthouse mobile scores from Google PageSpeed Insights API.';
      } else {
        setBadge(psiSourceBadge, 'Heuristic Fallback', 'warn');
        psiNote.textContent =
          psi.reason || 'Showing transparent HTML heuristic estimates (PageSpeed unavailable).';
      }
      applyPsiTile(psiPerf, psi.scores.performance);
      applyPsiTile(psiA11y, psi.scores.accessibility);
      applyPsiTile(psiSeo, psi.scores.seo);
    } else {
      setBadge(psiSourceBadge, 'N/A', 'sky');
      psiNote.textContent = 'PageSpeed scores not available for this response.';
      applyPsiTile(psiPerf, null);
      applyPsiTile(psiA11y, null);
      applyPsiTile(psiSeo, null);
    }

    const loadMs = typeof data.loadTimeMs === 'number' ? data.loadTimeMs : null;
    metricLoadTime.textContent = loadMs !== null ? `${loadMs} ms` : '—';
    if (loadMs === null) {
      setBadge(metricLoadBadge, 'N/A', 'sky');
    } else if (loadMs < 500) {
      setBadge(metricLoadBadge, 'Fast', 'pass');
    } else if (loadMs <= 1500) {
      setBadge(metricLoadBadge, 'Moderate', 'sky');
    } else {
      setBadge(metricLoadBadge, 'Slow', 'error');
    }
    metricHttpStatus.textContent = data.httpStatus
      ? `HTTP ${data.httpStatus} (single GET)`
      : 'HTTP response received';

    const totalIssues = designIssues.length + technicalIssues.length;
    metricIssueCount.textContent = String(totalIssues);
    if (totalIssues === 0) {
      setBadge(metricIssueBadge, 'All Clear', 'pass');
    } else if (totalIssues <= 3) {
      setBadge(metricIssueBadge, 'Needs Polish', 'warn');
    } else {
      setBadge(metricIssueBadge, 'Actionable', 'error');
    }
    metricChecksSummary.textContent = `${designIssues.length} UI / UX • ${technicalIssues.length} technical`;

    const robots = data.robots || {};
    metricRobotsStatus.textContent = robots.allowed ? 'Allowed' : 'Blocked';
    setBadge(metricRobotsBadge, robots.allowed ? 'Good' : 'Skipped', robots.allowed ? 'pass' : 'warn');
    metricRobotsRule.textContent = robots.rule || 'Checked before page GET.';

    const designChecks = Array.isArray(data.designChecks) ? data.designChecks : [];
    const technicalChecks = Array.isArray(data.technicalChecks) ? data.technicalChecks : [];
    const designGood = designChecks.filter((c) => c.rating === 'good').length;
    const techGood = technicalChecks.filter((c) => c.rating === 'good').length;

    setBadge(
      designChecksChip,
      `${designGood}/${designChecks.length} Good`,
      designGood === designChecks.length ? 'pass' : 'sky'
    );
    setBadge(
      techChecksChip,
      `${techGood}/${technicalChecks.length} Good`,
      techGood === technicalChecks.length ? 'pass' : 'sky'
    );

    renderCheckList(designChecksList, designChecks);
    renderCheckList(techChecksList, technicalChecks);

    setBadge(
      designIssuesChip,
      String(designIssues.length),
      designIssues.length === 0 ? 'pass' : 'warn'
    );
    setBadge(
      techIssuesChip,
      String(technicalIssues.length),
      technicalIssues.length === 0 ? 'pass' : 'sky'
    );

    renderIssueList(
      designIssuesList,
      designIssues,
      'Great job — no major UI, UX, or conversion friction detected in the homepage HTML.'
    );
    renderIssueList(
      techIssuesList,
      technicalIssues,
      'All 6 passive technical hygiene checks passed.'
    );

    emailTextarea.value = data.outreachEmail || '';
  }

  // ---- n8n Lead Cards Rendering ----
  function renderLeadCards(leads, meta) {
    resultsSection.hidden = true;
    leadsSection.hidden = false;

    const sorted = [...leads].sort((a, b) => {
      if (a.skipped && !b.skipped) return 1;
      if (!a.skipped && b.skipped) return -1;
      if (a.skipped && b.skipped) return 0;
      return (Number(a.uiScore) || 0) - (Number(b.uiScore) || 0);
    });

    currentLeads = sorted;
    currentLeadsMeta = meta || { label: 'n8n Lead Batch', checkedAt: new Date().toISOString() };

    const activeCount = sorted.filter((l) => !l.skipped).length;
    const skippedCount = sorted.length - activeCount;
    leadsSummaryLabel.textContent = `${sorted.length} ${
      sorted.length === 1 ? 'lead' : 'leads'
    } (${activeCount} audited${skippedCount ? `, ${skippedCount} skipped` : ''})`;

    saveLeadsHistoryBtn.disabled = sorted.length === 0;
    exportCsvBtn.disabled = sorted.length === 0;
    leadsEmpty.hidden = sorted.length > 0;
    leadsGrid.hidden = sorted.length === 0;
    leadsGrid.replaceChildren();

    sorted.forEach((lead, index) => {
      const card = document.createElement('article');
      card.className = `card lead-card ${lead.skipped ? 'is-skipped' : ''}`.trim();

      const header = document.createElement('div');
      header.className = 'lead-header';

      const identity = document.createElement('div');
      identity.className = 'lead-identity';

      const name = document.createElement('h3');
      name.className = 'lead-name';
      name.textContent = lead.businessName || lead.url || 'Unknown Site';

      const urlLink = document.createElement('a');
      urlLink.className = 'lead-url';
      urlLink.href = safeHttpUrl(lead.url);
      urlLink.target = '_blank';
      urlLink.rel = 'noopener noreferrer';
      urlLink.textContent = lead.url || '';

      identity.append(name, urlLink);

      const badges = document.createElement('div');
      badges.className = 'lead-badges';

      if (lead.skipped) {
        const skipBadge = document.createElement('span');
        setBadge(skipBadge, 'Skipped', 'warn');
        badges.appendChild(skipBadge);
      } else {
        const score = typeof lead.uiScore === 'number' ? lead.uiScore : null;
        if (score !== null) {
          const scorePill = document.createElement('span');
          scorePill.className = `lead-score-pill ${scoreClass(score)}`.trim();
          scorePill.textContent = `${score}/100`;
          badges.appendChild(scorePill);
        }

        const gradeBadge = document.createElement('span');
        const gradeLabel = lead.uiGrade || 'Scored';
        setBadge(gradeBadge, gradeLabel, gradeBadgeVariant(gradeLabel, score));
        badges.appendChild(gradeBadge);
      }

      if (typeof lead.loadTimeMs === 'number') {
        const timeBadge = document.createElement('span');
        setBadge(timeBadge, `${lead.loadTimeMs} ms`, lead.loadTimeMs > 1500 ? 'error' : 'sky');
        badges.appendChild(timeBadge);
      }

      header.append(identity, badges);
      card.appendChild(header);

      if (lead.skipped) {
        const skipBox = document.createElement('p');
        skipBox.className = 'lead-skip-banner';
        skipBox.textContent = lead.reason || 'Skipped safely during passive check.';
        card.appendChild(skipBox);
        leadsGrid.appendChild(card);
        return;
      }

      const designIssues = Array.isArray(lead.designIssues) ? lead.designIssues : [];
      const techIssues = Array.isArray(lead.technicalIssues) ? lead.technicalIssues : [];

      const details = document.createElement('details');
      details.className = 'lead-details';
      if (index === 0) details.open = true; // Auto-expand weakest opportunity first!

      const summary = document.createElement('summary');
      summary.className = 'lead-summary';
      summary.textContent = `View ${designIssues.length} UI / UX & ${techIssues.length} technical ${
        designIssues.length + techIssues.length === 1 ? 'item' : 'items'
      } + Draft Outreach Email`;
      details.appendChild(summary);

      const body = document.createElement('div');
      body.className = 'lead-details-body';

      // Left column: issues
      const issuesCol = document.createElement('div');

      const designHead = document.createElement('h4');
      designHead.className = 'lead-subhead';
      designHead.textContent = `UI / Customer Attraction Issues (${designIssues.length})`;
      issuesCol.appendChild(designHead);

      if (designIssues.length === 0) {
        const ok = document.createElement('p');
        ok.className = 'lead-clean-note';
        ok.textContent = 'No major UI or conversion issues detected.';
        issuesCol.appendChild(ok);
      } else {
        const ul = document.createElement('ul');
        ul.className = 'lead-issue-list';
        for (const text of designIssues) {
          const li = document.createElement('li');
          li.textContent = text;
          ul.appendChild(li);
        }
        issuesCol.appendChild(ul);
      }

      const techHead = document.createElement('h4');
      techHead.className = 'lead-subhead';
      techHead.textContent = `Technical Hygiene Issues (${techIssues.length})`;
      issuesCol.appendChild(techHead);

      if (techIssues.length === 0) {
        const ok = document.createElement('p');
        ok.className = 'lead-clean-note';
        ok.textContent = 'All basic technical hygiene checks passed.';
        issuesCol.appendChild(ok);
      } else {
        const ul = document.createElement('ul');
        ul.className = 'lead-issue-list';
        for (const text of techIssues) {
          const li = document.createElement('li');
          li.textContent = text;
          ul.appendChild(li);
        }
        issuesCol.appendChild(ul);
      }

      // Right column: copyable email draft
      const emailCol = document.createElement('div');
      const emailHead = document.createElement('div');
      emailHead.className = 'lead-email-head';

      const emailLabel = document.createElement('h4');
      emailLabel.className = 'lead-subhead';
      emailLabel.style.margin = '0';
      emailLabel.textContent = 'Draft Outreach Email';

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-small btn-secondary';
      copyBtn.textContent = 'Copy Draft Email';

      emailHead.append(emailLabel, copyBtn);

      const emailBox = document.createElement('textarea');
      emailBox.className = 'lead-email-box';
      emailBox.readOnly = true;
      emailBox.rows = 8;
      emailBox.value = lead.outreachEmail || '';

      copyBtn.addEventListener('click', async () => {
        const copied = await copyTextToClipboard(emailBox.value, emailBox);
        copyBtn.textContent = copied ? 'Copied!' : 'Selected — Ctrl+C';
        window.setTimeout(() => {
          copyBtn.textContent = 'Copy Draft Email';
        }, 1800);
      });

      emailCol.append(emailHead, emailBox);
      body.append(issuesCol, emailCol);
      details.appendChild(body);
      card.appendChild(details);
      leadsGrid.appendChild(card);
    });
  }

  // ---- CSV Export (Formula-injection safe, Zero PII) ----
  function escapeCsvCell(value) {
    let str = value === null || value === undefined ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(str)) {
      str = `'${str}`;
    }
    if (/[",\r\n]/.test(str)) {
      str = `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  }

  exportCsvBtn.addEventListener('click', () => {
    if (currentLeads.length === 0) return;

    const headers = [
      'Business Name',
      'URL',
      'Skipped',
      'Reason',
      'Load Time (ms)',
      'UI Score',
      'UI Grade',
      'Design Issues',
      'Technical Issues',
      'Outreach Email Draft',
    ];

    const rows = [
      headers.map(escapeCsvCell).join(','),
      ...currentLeads.map((lead) =>
        [
          lead.businessName || '',
          lead.url || '',
          lead.skipped ? 'Yes' : 'No',
          lead.reason || '',
          lead.loadTimeMs ?? '',
          lead.uiScore ?? '',
          lead.uiGrade || '',
          Array.isArray(lead.designIssues) ? lead.designIssues.join(' | ') : '',
          Array.isArray(lead.technicalIssues) ? lead.technicalIssues.join(' | ') : '',
          lead.outreachEmail || '',
        ]
          .map(escapeCsvCell)
          .join(',')
      ),
    ];

    const blob = new Blob([rows.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
    const downloadUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const stamp = new Date().toISOString().slice(0, 10);
    link.href = downloadUrl;
    link.download = `sitecheck-leads-${stamp}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(downloadUrl);
    showStatus(`Exported ${currentLeads.length} lead(s) to CSV (zero PII included).`, 'success');
  });

  // ---- Save Batch to History ----
  saveLeadsHistoryBtn.addEventListener('click', () => {
    if (currentLeads.length === 0) return;
    const entry = {
      type: 'batch',
      label: currentLeadsMeta?.label || `n8n Batch (${currentLeads.length} leads)`,
      checkedAt: currentLeadsMeta?.checkedAt || new Date().toISOString(),
      leads: currentLeads,
    };
    saveHistory([entry, ...memoryHistory]);
    renderHistory();
    saveLeadsHistoryBtn.textContent = 'Saved!';
    window.setTimeout(() => {
      saveLeadsHistoryBtn.textContent = 'Save to History';
    }, 1800);
  });

  // ---- History List (supports Single Audits & Saved n8n Batches) ----
  function renderHistory() {
    historyList.replaceChildren();
    const hasItems = memoryHistory.length > 0;
    historyEmpty.hidden = hasItems;
    historyList.hidden = !hasItems;
    clearHistoryBtn.hidden = !hasItems;

    if (!hasItems) return;

    for (const entry of memoryHistory) {
      const li = document.createElement('li');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'history-item-btn';

      const site = document.createElement('span');
      site.className = 'history-site';

      const meta = document.createElement('div');
      meta.className = 'history-meta';

      if (entry.type === 'batch' && Array.isArray(entry.leads)) {
        site.textContent = entry.label || `n8n Lead Batch`;
        const batchBadge = document.createElement('span');
        setBadge(batchBadge, `n8n • ${entry.leads.length} leads`, 'sky');
        meta.appendChild(batchBadge);
      } else {
        site.textContent = entry.finalUrl || entry.url;
        if (entry.skipped) {
          const skipBadge = document.createElement('span');
          setBadge(skipBadge, 'Skipped (robots.txt)', 'warn');
          meta.appendChild(skipBadge);
        } else {
          if (typeof entry.uiScore === 'number') {
            const uiVariant = entry.uiScore >= 80 ? 'pass' : entry.uiScore >= 55 ? 'warn' : 'error';
            const uiBadge = document.createElement('span');
            setBadge(uiBadge, `UI ${entry.uiScore}/100`, uiVariant);
            meta.appendChild(uiBadge);
          }

          if (typeof entry.loadTimeMs === 'number') {
            const speedBadge = document.createElement('span');
            setBadge(speedBadge, `${entry.loadTimeMs} ms`, 'sky');
            meta.appendChild(speedBadge);
          }

          const issueBadge = document.createElement('span');
          setBadge(
            issueBadge,
            entry.issueCount === 1 ? '1 issue' : `${entry.issueCount} issues`,
            entry.issueCount === 0 ? 'pass' : 'warn'
          );
          meta.appendChild(issueBadge);
        }
      }

      const time = document.createElement('span');
      time.className = 'history-time';
      time.textContent = formatTimestamp(entry.checkedAt);
      meta.appendChild(time);

      btn.append(site, meta);
      btn.addEventListener('click', () => {
        hideStatus();
        if (entry.type === 'batch' && Array.isArray(entry.leads)) {
          renderLeadCards(entry.leads, { label: entry.label, checkedAt: entry.checkedAt });
          leadsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        } else {
          activateTab('single');
          urlInput.value = entry.url;
          renderAuditResult(entry);
          resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      });

      li.appendChild(btn);
      historyList.appendChild(li);
    }
  }

  function addSingleToHistory(entry) {
    const key = entry.finalUrl || entry.url;
    const filtered = memoryHistory.filter(
      (item) => item.type === 'batch' || (item.finalUrl || item.url) !== key
    );
    saveHistory([entry, ...filtered]);
    renderHistory();
  }

  // ---- Shared n8n Webhook Caller (60s timeout) ----
  async function callN8nWebhook(payload) {
    const controller = new AbortController();
    const timerId = window.setTimeout(() => controller.abort(), N8N_TIMEOUT_MS);

    try {
      const response = await fetch(N8N_WEBHOOK_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      let data;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      if (!response.ok) {
        const msg =
          data && (data.message || data.error)
            ? data.message || data.error
            : `n8n webhook returned HTTP ${response.status}.`;
        throw new Error(msg);
      }

      if (Array.isArray(data)) return data;
      if (data && data.url) return [data];
      if (data && Array.isArray(data.results)) return data.results;
      return [];
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new Error(
          'The n8n Agent timed out after 60 seconds. Try a smaller limit (e.g., 3–5 sites) or retry.'
        );
      }
      if (err instanceof TypeError) {
        throw new Error(
          'Network or CORS error reaching the n8n Agent webhook. Check your connection and try again.'
        );
      }
      throw err;
    } finally {
      window.clearTimeout(timerId);
    }
  }

  // ---- Form 1: Single Local URL Audit ----
  singleForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const rawUrl = urlInput.value.trim();

    if (!rawUrl) {
      showStatus('Please enter a public website URL like https://example.com.', 'error');
      urlInput.focus();
      return;
    }

    setControlsBusy(true, auditBtn, 'Auditing UI & UX…', 'Run Safe Audit');
    copyFeedback.textContent = '';
    showStatus(
      'Checking robots.txt, running 1 passive GET, analyzing UI/UX signals, and checking Mobile PageSpeed…',
      'loading'
    );

    try {
      const response = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: rawUrl }),
      });

      const payload = await response.json();

      if (!response.ok || payload.status === 'error') {
        showStatus(payload.reason || 'Could not complete the passive audit.', 'error');
        return;
      }

      renderAuditResult(payload);
      addSingleToHistory(payload);

      if (payload.skipped) {
        showStatus('Audit skipped safely to honor robots.txt rules.', 'warning');
      } else {
        showStatus(
          `Audit complete — UI Score ${payload.uiScore}/100 (${payload.uiGrade}) • ${payload.loadTimeMs} ms initial response.`,
          'success'
        );
      }
    } catch {
      showStatus('Could not reach the local SiteCheck server. Make sure it is running.', 'error');
    } finally {
      setControlsBusy(false, auditBtn, 'Auditing UI & UX…', 'Run Safe Audit');
    }
  });

  // ---- Form 2: n8n Auto-Find Leads ----
  discoverForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const niche = nicheInput.value.trim();
    const city = cityInput.value.trim();
    const limit = Math.min(10, Math.max(1, Math.floor(Number(limitInput.value) || 5)));
    limitInput.value = String(limit);

    if (!niche || !city) {
      showStatus('Please enter both a niche (e.g., dental clinic) and a city (e.g., Mumbai).', 'error');
      (!niche ? nicheInput : cityInput).focus();
      return;
    }

    setControlsBusy(true, discoverBtn, 'Finding & Auditing…', 'Find & Audit Leads');
    showStatus(
      `Discovering sites via OpenStreetMap & running passive audits for "${niche}" in ${city} (2s pause per site, up to ~${
        limit * 4 + 8
      }s)…`,
      'loading'
    );

    try {
      const leads = await callN8nWebhook({ niche, city, limit });
      renderLeadCards(leads, {
        label: `${niche} — ${city} (${leads.length})`,
        checkedAt: new Date().toISOString(),
      });
      leadsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });

      if (leads.length === 0) {
        showStatus(
          `No public business websites found in OpenStreetMap for "${niche}" in ${city}.`,
          'warning'
        );
      } else {
        showStatus(
          `Found and processed ${leads.length} lead(s) — sorted weakest UI score first.`,
          'success'
        );
      }
    } catch (err) {
      showStatus(err.message || 'Auto-discovery failed.', 'error');
    } finally {
      setControlsBusy(false, discoverBtn, 'Finding & Auditing…', 'Find & Audit Leads');
    }
  });

  // ---- Form 3: n8n Batch Audit ----
  batchForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const rawLines = parseBatchLines();

    if (rawLines.length === 0) {
      showStatus('Paste at least one public URL (one per line) to run a batch audit.', 'error');
      batchTextarea.focus();
      return;
    }

    const urls = rawLines.slice(0, 10);
    setControlsBusy(true, batchBtn, 'Running Batch…', 'Run Batch Audit');
    showStatus(
      `Running passive n8n batch audit on ${urls.length} URL(s) (2s pause per site, checking robots.txt first)…`,
      'loading'
    );

    try {
      const leads = await callN8nWebhook({ urls });
      renderLeadCards(leads, {
        label: `Batch Audit (${leads.length} sites)`,
        checkedAt: new Date().toISOString(),
      });
      leadsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
      showStatus(
        `Batch complete — ${leads.length} site(s) processed and sorted weakest UI score first.`,
        'success'
      );
    } catch (err) {
      showStatus(err.message || 'Batch audit failed.', 'error');
    } finally {
      setControlsBusy(false, batchBtn, 'Running Batch…', 'Run Batch Audit');
    }
  });

  // ---- Single Audit Copy Email ----
  copyEmailBtn.addEventListener('click', async () => {
    const text = emailTextarea.value;
    if (!text) return;
    const copied = await copyTextToClipboard(text, emailTextarea);
    copyFeedback.textContent = copied
      ? 'Customer-focused draft copied to clipboard!'
      : 'Selected the email draft — press Ctrl+C (or Cmd+C) to copy.';
    if (copied) {
      copyEmailBtn.textContent = 'Copied!';
      window.setTimeout(() => {
        copyEmailBtn.textContent = 'Copy Draft';
      }, 1800);
    }
  });

  clearHistoryBtn.addEventListener('click', () => {
    saveHistory([]);
    renderHistory();
  });

  renderHistory();
})();
