'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns').promises;
const net = require('node:net');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const USER_AGENT = 'SafePublicSiteAuditor/1.0 (+passive-design-check)';
const REQUEST_TIMEOUT_MS = 10_000;
const PAGESPEED_TIMEOUT_MS = 12_000;
const MAX_ROBOTS_BYTES = 128 * 1024;
const MAX_HTML_BYTES = 2 * 1024 * 1024;
const MAX_REQUEST_BODY_BYTES = 16 * 1024;
const SLOW_HTML_THRESHOLD_MS = 1500;
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const CTA_PATTERNS = [
  { label: 'Get Started', regex: /\bget\s+started\b/i },
  { label: 'Contact', regex: /\bcontact(\s+us)?\b/i },
  { label: 'Book', regex: /\bbook(\s+now|\s+a\s+\w+)?\b/i },
  { label: 'Enquire', regex: /\b(enquire|inquire|enquiry|inquiry)\b/i },
  { label: 'Buy', regex: /\b(buy(\s+now)?|shop(\s+now)?|order(\s+now)?)\b/i },
  { label: 'Sign Up', regex: /\b(sign\s*up|register|join(\s+now|\s+free)?|start\s+free)\b/i },
  { label: 'Request Demo', regex: /\b(request(\s+a)?\s+demo|schedule(\s+a)?\s+(call|demo)|free\s+trial)\b/i },
  { label: 'Get Quote', regex: /\b(get(\s+a)?\s+quote|request(\s+a)?\s+quote)\b/i },
  { label: 'Invest / Explore', regex: /\b(invest(\s+now)?|explore(\s+now)?|learn\s+more|view\s+plans|see\s+pricing|get\s+in\s+touch|talk\s+to\s+us)\b/i },
];

/**
 * Checks whether an IPv4/IPv6 address is private, loopback, link-local, or otherwise non-public.
 */
function isNonPublicIp(ip) {
  const clean = ip.split('%')[0].toLowerCase();

  if (clean.startsWith('::ffff:')) {
    const embedded = clean.slice(7);
    if (net.isIPv4(embedded)) {
      return isNonPublicIp(embedded);
    }
  }

  if (net.isIPv4(clean)) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && parts[2] === 2) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && parts[2] === 100) return true;
    if (a === 203 && b === 0 && parts[2] === 113) return true;
    if (a >= 224) return true;
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true;
    }
    if (clean.startsWith('ff')) return true;
    return false;
  }

  return true;
}

/**
 * Validates and normalizes a user-supplied URL, ensuring it points to a public HTTP(S) host.
 */
async function validateAndNormalizeUrl(rawInput) {
  if (typeof rawInput !== 'string') {
    throw new Error('Please provide a valid website URL string.');
  }

  let trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a website URL (for example, https://example.com).');
  }

  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    trimmed = `https://${trimmed}`;
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('That does not look like a valid URL. Try https://example.com.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only public http:// and https:// URLs are supported.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are not allowed.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new Error('Local or internal hostnames cannot be audited.');
  }

  if (net.isIP(hostname)) {
    if (isNonPublicIp(hostname)) {
      throw new Error('Private, loopback, or reserved IP addresses cannot be audited.');
    }
  } else {
    let records;
    try {
      records = await dns.lookup(hostname, { all: true, verbatim: true });
    } catch {
      throw new Error(`Could not resolve domain "${hostname}". Please double-check the address.`);
    }

    if (!records || records.length === 0) {
      throw new Error(`No DNS records found for "${hostname}".`);
    }

    for (const record of records) {
      if (isNonPublicIp(record.address)) {
        throw new Error('Refusing to audit a host that resolves to a private or local network address.');
      }
    }
  }

  parsed.hash = '';
  return parsed;
}

/**
 * Reads a fetch Response body up to maxBytes to prevent excessive memory usage.
 */
async function readTextLimited(response, maxBytes) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        const excess = total - maxBytes;
        chunks.push(value.subarray(0, value.byteLength - excess));
        await reader.cancel();
        break;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

/**
 * Parses robots.txt according to standard User-agent grouping rules.
 */
function parseRobotsTxt(text, targetPath) {
  const lines = text.split(/\r?\n/);
  const groups = [];
  let currentGroup = null;
  let lastDirective = null;

  for (const rawLine of lines) {
    const commentIndex = rawLine.indexOf('#');
    const line = (commentIndex === -1 ? rawLine : rawLine.slice(0, commentIndex)).trim();
    if (!line) continue;

    const colonIndex = line.indexOf(':');
    if (colonIndex === -1) continue;

    const field = line.slice(0, colonIndex).trim().toLowerCase();
    const value = line.slice(colonIndex + 1).trim();

    if (field === 'user-agent') {
      if (!currentGroup || lastDirective !== 'user-agent') {
        currentGroup = { agents: [], allows: [], disallows: [] };
        groups.push(currentGroup);
      }
      if (value) {
        currentGroup.agents.push(value.toLowerCase());
      }
      lastDirective = 'user-agent';
    } else if (field === 'disallow' && currentGroup) {
      currentGroup.disallows.push(value);
      lastDirective = 'disallow';
    } else if (field === 'allow' && currentGroup) {
      currentGroup.allows.push(value);
      lastDirective = 'allow';
    } else {
      lastDirective = field;
    }
  }

  const wildcardGroups = groups.filter((g) => g.agents.includes('*'));
  const wildcardDisallowAll = wildcardGroups.some((g) =>
    g.disallows.some((rule) => rule === '/')
  );

  const uaToken = 'safepublicsiteauditor';
  const specificGroups = groups.filter((g) =>
    g.agents.some((agent) => agent !== '*' && uaToken.startsWith(agent))
  );

  if (wildcardDisallowAll) {
    return {
      allowed: false,
      rule: 'Disallow: / for User-agent: *',
      reason: 'Site skipped because robots.txt contains "Disallow: /" for User-agent: *.',
    };
  }

  const specificDisallowAll = specificGroups.some((g) =>
    g.disallows.some((rule) => rule === '/')
  );
  if (specificDisallowAll) {
    return {
      allowed: false,
      rule: 'Disallow: / for SafePublicSiteAuditor',
      reason: 'Site skipped because robots.txt disallows SafePublicSiteAuditor from crawling "/".',
    };
  }

  const activeGroups = specificGroups.length > 0 ? specificGroups : wildcardGroups;
  const rules = [];
  for (const g of activeGroups) {
    for (const d of g.disallows) {
      if (d) rules.push({ type: 'disallow', pattern: d });
    }
    for (const a of g.allows) {
      if (a) rules.push({ type: 'allow', pattern: a });
    }
  }

  const matchesPattern = (pattern, target) => {
    const endAnchored = pattern.endsWith('$');
    const cleanPattern = endAnchored ? pattern.slice(0, -1) : pattern;
    const escaped = cleanPattern
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '.*');
    const regex = new RegExp(`^${escaped}${endAnchored ? '$' : ''}`);
    return regex.test(target);
  };

  let bestMatch = null;
  for (const rule of rules) {
    if (matchesPattern(rule.pattern, targetPath)) {
      if (
        !bestMatch ||
        rule.pattern.length > bestMatch.pattern.length ||
        (rule.pattern.length === bestMatch.pattern.length && rule.type === 'allow')
      ) {
        bestMatch = rule;
      }
    }
  }

  if (bestMatch && bestMatch.type === 'disallow') {
    return {
      allowed: false,
      rule: `Disallow: ${bestMatch.pattern}`,
      reason: `Site skipped because robots.txt disallows "${targetPath}" (rule: Disallow: ${bestMatch.pattern}).`,
    };
  }

  return {
    allowed: true,
    rule: bestMatch ? `Allow: ${bestMatch.pattern}` : 'No Disallow: / rule for *',
    reason: null,
  };
}

/**
 * Fetches and checks /robots.txt before any page request.
 */
async function checkRobotsTxt(targetUrl) {
  const robotsUrl = new URL('/robots.txt', targetUrl.origin);
  const targetPath = `${targetUrl.pathname || '/'}${targetUrl.search || ''}`;

  try {
    const response = await fetch(robotsUrl.href, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/plain, */*;q=0.1',
      },
    });

    if (response.status === 404 || response.status === 410) {
      await response.body?.cancel();
      return {
        url: robotsUrl.href,
        status: response.status,
        allowed: true,
        rule: `No robots.txt found (HTTP ${response.status})`,
        reason: null,
      };
    }

    if (!response.ok) {
      await response.body?.cancel();
      return {
        url: robotsUrl.href,
        status: response.status,
        allowed: true,
        rule: `robots.txt returned HTTP ${response.status} (treated as unspecified)`,
        reason: null,
      };
    }

    const body = await readTextLimited(response, MAX_ROBOTS_BYTES);
    const parsed = parseRobotsTxt(body, targetPath);

    return {
      url: robotsUrl.href,
      status: response.status,
      allowed: parsed.allowed,
      rule: parsed.rule,
      reason: parsed.reason,
    };
  } catch (err) {
    const isTimeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    const errCode = err?.cause?.code || err?.code || null;
    const suffix = errCode ? ` (${errCode})` : '';
    return {
      url: robotsUrl.href,
      status: null,
      allowed: false,
      rule: isTimeout ? 'Timed out fetching robots.txt' : `Could not fetch robots.txt${suffix}`,
      reason: isTimeout
        ? 'Site skipped because robots.txt timed out after 10 seconds — refusing to proceed without checking crawl rules.'
        : `Site skipped because robots.txt could not be retrieved safely${suffix} to verify crawl permission.`,
    };
  }
}

/**
 * Extracts an attribute value from an HTML opening tag string.
 */
function getAttribute(tag, attrName) {
  const regex = new RegExp(
    `(?:^|\\s)${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`' + `]+))`,
    'i'
  );
  const match = tag.match(regex);
  if (!match) return null;
  return (match[1] ?? match[2] ?? match[3] ?? '').trim();
}

function hasAttribute(tag, attrName) {
  const regex = new RegExp(`(?:^|\\s)${attrName}(?:\\s*=|\\s|/?>)`, 'i');
  return regex.test(tag);
}

/**
 * Strips script/style/noscript/comments so HTML heuristics never inspect JS strings or CSS code.
 */
function stripNonMarkupContent(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ');
}

function stripTagsToText(fragment) {
  return fragment
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&[a-z]+;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Extracts the inner HTML of the first matching block tag safely (supports nested tags of same name).
 */
function extractFirstBalancedBlock(html, tagName) {
  const openRegex = new RegExp(`<${tagName}\\b[^>]*>`, 'i');
  const openMatch = openRegex.exec(html);
  if (!openMatch) return null;

  const startInner = openMatch.index + openMatch[0].length;
  const tokenRegex = new RegExp(`<(\\/?)${tagName}\\b[^>]*>`, 'gi');
  tokenRegex.lastIndex = startInner;

  let depth = 1;
  let token;
  while ((token = tokenRegex.exec(html)) !== null) {
    if (token[1] === '/') {
      depth -= 1;
      if (depth === 0) {
        return html.slice(startInner, token.index);
      }
    } else if (!token[0].endsWith('/>')) {
      depth += 1;
    }
  }

  return html.slice(startInner, Math.min(html.length, startInner + 16_000));
}

/**
 * Counts top-level <a> elements inside a nav/header block (ignoring deeply nested dropdown <ul> submenus).
 */
function countTopLevelNavLinks(navHtml) {
  // Collapse nested <ul>...</ul> inside <li>...</li> so mega-menus don't inflate top-level counts.
  let cleaned = navHtml;
  const hasLists = /<ul\b/i.test(cleaned);
  if (hasLists) {
    // Strip one or more nested <ul> inside <ul> by tracking ul depth.
    let result = '';
    let i = 0;
    let ulDepth = 0;
    const tagRe = /<(\/?)ul\b[^>]*>/gi;
    let m;
    while ((m = tagRe.exec(cleaned)) !== null) {
      if (ulDepth <= 1) {
        result += cleaned.slice(i, m.index);
      }
      if (m[1] === '/') {
        ulDepth = Math.max(0, ulDepth - 1);
      } else {
        ulDepth += 1;
      }
      i = tagRe.lastIndex;
    }
    if (ulDepth <= 1) {
      result += cleaned.slice(i);
    }
    cleaned = result;
  }

  const anchors = cleaned.match(/<a\b[^>]*>[\s\S]*?<\/a>/gi) || [];
  let count = 0;
  for (const anchor of anchors) {
    const text = stripTagsToText(anchor);
    const hasImg = /<img\b/i.test(anchor);
    const href = (getAttribute(anchor, 'href') || '').trim();
    // Skip empty anchors, skip-to-content links, and standalone logo image links.
    if (!text && !hasImg) continue;
    if (/^skip\s+to\s+(main|content)/i.test(text)) continue;
    if (!text && hasImg) continue;
    if (href === '' || href.toLowerCase().startsWith('javascript:')) continue;
    count += 1;
  }
  return count;
}

/**
 * Inspects only structural meta/link tags in <head> (zero PII extraction).
 */
function inspectHeadTags(html) {
  const headMatch = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const headSlice = headMatch ? headMatch[1] : html.slice(0, 65_536);

  const metaTags = headSlice.match(/<meta\b[^>]*>/gi) || [];
  const linkTags = headSlice.match(/<link\b[^>]*>/gi) || [];

  let hasViewport = false;
  let viewportContent = null;
  let hasDescription = false;
  let descriptionLength = 0;
  let hasOgTitle = false;
  let hasOgImage = false;
  let hasOgDescription = false;

  for (const tag of metaTags) {
    const name = (getAttribute(tag, 'name') || '').toLowerCase();
    const property = (getAttribute(tag, 'property') || '').toLowerCase();
    const content = getAttribute(tag, 'content');
    const hasContent = Boolean(content && content.trim().length > 0);

    if (name === 'viewport' && hasContent) {
      hasViewport = true;
      viewportContent = content.trim();
    }
    if (name === 'description' && hasContent) {
      hasDescription = true;
      descriptionLength = content.trim().length;
    }
    if ((property === 'og:title' || name === 'og:title') && hasContent) {
      hasOgTitle = true;
    }
    if ((property === 'og:image' || name === 'og:image') && hasContent) {
      hasOgImage = true;
    }
    if ((property === 'og:description' || name === 'og:description') && hasContent) {
      hasOgDescription = true;
    }
  }

  let hasFavicon = false;
  let hasStylesheet = false;
  let hasWebfontLink = false;
  let stylesheetCount = 0;

  for (const tag of linkTags) {
    const rel = (getAttribute(tag, 'rel') || '').toLowerCase();
    const href = (getAttribute(tag, 'href') || '').toLowerCase();

    if (/\b(icon|apple-touch-icon|mask-icon)\b/.test(rel) && href) {
      hasFavicon = true;
    }
    if (/\bstylesheet\b/.test(rel) && href) {
      hasStylesheet = true;
      stylesheetCount += 1;
    }
    if (
      /fonts\.googleapis\.com|fonts\.gstatic\.com|use\.typekit\.net|fonts\.bunny\.net|fonts\.cdnfonts\.com|font-awesome/.test(
        href
      )
    ) {
      if (!/font-awesome/.test(href)) {
        hasWebfontLink = true;
      }
    }
    if (rel === 'preload' && (getAttribute(tag, 'as') || '').toLowerCase() === 'font') {
      hasWebfontLink = true;
    }
  }

  return {
    hasViewport,
    viewportContent,
    hasDescription,
    descriptionLength,
    hasOgTitle,
    hasOgImage,
    hasOgDescription,
    hasFavicon,
    hasStylesheet,
    stylesheetCount,
    hasWebfontLink,
  };
}

/**
 * Computes passive UI, UX, Design & Customer Attraction checks from a single HTML document.
 * Strictly avoids extracting personal data (emails, phone numbers, names, forms).
 */
function runDesignAndUxAudit(html, headInfo) {
  const inlineStylesText = (html.match(/<style\b[^>]*>[\s\S]*?<\/style>/gi) || []).join('\n');
  const markup = stripNonMarkupContent(html);
  const bodyMatch = markup.match(/<body\b[^>]*>([\s\S]*)<\/body>/i);
  const bodyMarkup = bodyMatch ? bodyMatch[1] : markup;

  const designChecks = [];
  const designIssues = [];
  let uiScore = 0;

  // ------------------------------------------------------------------
  // 1. Hero Section Clarity (20 pts)
  // ------------------------------------------------------------------
  const h1Matches = bodyMarkup.match(/<h1\b[^>]*>[\s\S]*?<\/h1>/gi) || [];
  const nonEmptyH1Lengths = h1Matches
    .map((block) => stripTagsToText(block).length)
    .filter((len) => len > 0);
  const h1Count = nonEmptyH1Lengths.length;
  const primaryH1Length = nonEmptyH1Lengths[0] || 0;

  if (h1Count === 1 && primaryH1Length >= 12 && primaryH1Length <= 85) {
    uiScore += 20;
    designChecks.push({
      id: 'hero-h1',
      label: 'Hero Headline (<h1>)',
      rating: 'good',
      score: '20/20',
      detail: `Single clear <h1> headline (${primaryH1Length} chars).`,
    });
  } else if (h1Count === 0) {
    designChecks.push({
      id: 'hero-h1',
      label: 'Hero Headline (<h1>)',
      rating: 'outdated',
      score: '0/20',
      detail: 'No visible <h1> headline found on the homepage.',
    });
    designIssues.push({
      id: 'missing-h1',
      category: 'UI / Customer Attraction',
      severity: 'high',
      title: 'Missing main <h1> hero headline',
      explanation:
        'Visitors decide whether a page is relevant in seconds. Without a clear <h1> headline, first-time customers have to guess what you offer.',
      recommendation:
        'Add one clear, benefit-driven <h1> headline (about 20–75 characters) right at the top of the homepage.',
    });
  } else {
    uiScore += 11;
    const reasonParts = [];
    if (h1Count > 1) reasonParts.push(`${h1Count} <h1> tags found (best to use 1 main headline)`);
    if (primaryH1Length < 12) reasonParts.push(`main headline is very short (${primaryH1Length} chars)`);
    if (primaryH1Length > 85) reasonParts.push(`main headline is quite long (${primaryH1Length} chars)`);

    designChecks.push({
      id: 'hero-h1',
      label: 'Hero Headline (<h1>)',
      rating: 'polish',
      score: '11/20',
      detail: reasonParts.join('; ') + '.',
    });
    designIssues.push({
      id: 'weak-h1-clarity',
      category: 'UI / Customer Attraction',
      severity: 'medium',
      title: 'Hero headline (<h1>) could be clearer',
      explanation: `Found ${reasonParts.join(' and ')}. A single, punchy headline makes the value proposition easier to scan on both desktop and mobile.`,
      recommendation:
        'Use exactly one <h1> tag for your main promise and aim for roughly 20–75 characters.',
    });
  }

  // ------------------------------------------------------------------
  // 2. Call-to-Action (CTA) Above the Fold (20 pts)
  // ------------------------------------------------------------------
  // Heuristic: inspect the first 22 KB of visible body HTML as the likely above-the-fold area.
  const foldSlice = bodyMarkup.slice(0, 22_000);
  const clickableRegex = /<(?:a|button)\b[^>]*>[\s\S]*?<\/(?:a|button)>/gi;
  const matchedCtas = new Set();
  let clickable;
  while ((clickable = clickableRegex.exec(foldSlice)) !== null) {
    const tagText = stripTagsToText(clickable[0]).slice(0, 60);
    if (!tagText) continue;
    for (const pattern of CTA_PATTERNS) {
      if (pattern.regex.test(tagText)) {
        matchedCtas.add(pattern.label);
      }
    }
  }
  const ctaLabels = Array.from(matchedCtas);

  if (ctaLabels.length >= 2) {
    uiScore += 20;
    designChecks.push({
      id: 'cta-above-fold',
      label: 'Call-to-Action (CTA)',
      rating: 'good',
      score: '20/20',
      detail: `Strong action prompts detected early (${ctaLabels.slice(0, 4).join(', ')}).`,
    });
  } else if (ctaLabels.length === 1) {
    uiScore += 14;
    designChecks.push({
      id: 'cta-above-fold',
      label: 'Call-to-Action (CTA)',
      rating: 'polish',
      score: '14/20',
      detail: `1 action prompt found early (${ctaLabels[0]}).`,
    });
  } else {
    designChecks.push({
      id: 'cta-above-fold',
      label: 'Call-to-Action (CTA)',
      rating: 'outdated',
      score: '2/20',
      detail: 'No clear action button/link detected near the top of the page.',
    });
    uiScore += 2;
    designIssues.push({
      id: 'missing-cta',
      category: 'UI / Customer Attraction',
      severity: 'high',
      title: 'No clear Call-to-Action (CTA) near the top',
      explanation:
        'Interested visitors need an obvious next step ("Get Started", "Book a Call", "Contact Us", or "Buy"). Without one above the fold, potential leads often bounce.',
      recommendation:
        'Place one high-contrast primary action button directly beneath your hero headline.',
    });
  }

  // ------------------------------------------------------------------
  // 3. Modern Design Signals (20 pts)
  // ------------------------------------------------------------------
  const inlineStyleCount = (markup.match(/\sstyle\s*=\s*(?:"[^"]*"|'[^']*')/gi) || []).length;
  const deprecatedTags = ['font', 'center', 'marquee', 'blink', 'big', 'strike', 'frameset', 'frame'];
  const foundDeprecated = [];
  for (const tag of deprecatedTags) {
    const matches = markup.match(new RegExp(`<${tag}\\b`, 'gi'));
    if (matches && matches.length > 0) {
      foundDeprecated.push(`<${tag}> (${matches.length})`);
    }
  }

  const tableMatches = bodyMarkup.match(/<table\b[^>]*>/gi) || [];
  const hasTableHead = /<th\b|<thead\b/i.test(bodyMarkup);
  const layoutTableAttrs = tableMatches.filter((t) =>
    /\b(cellpadding|cellspacing|bgcolor)\s*=/i.test(t)
  ).length;
  const suspectTableLayout = layoutTableAttrs > 0 || (tableMatches.length >= 3 && !hasTableHead);

  const hasFontFace = /@font-face\b/i.test(inlineStylesText);
  const hasCustomWebfonts = headInfo.hasWebfontLink || hasFontFace;
  const hasModernCssSignals =
    /@media\b|\bdisplay\s*:\s*(?:flex|grid)\b|\bgrid-template|\b--[a-z0-9-]+\s*:/i.test(
      inlineStylesText
    ) || /\b(?:flex|grid|sm:|md:|lg:|col-md-|container-fluid)\b/.test(bodyMarkup);
  const hasResponsiveCss = headInfo.hasViewport && (headInfo.hasStylesheet || hasModernCssSignals);

  let modernPoints = 20;
  const modernNotes = [];

  if (foundDeprecated.length > 0) {
    modernPoints -= 8;
    modernNotes.push(`Deprecated tags: ${foundDeprecated.join(', ')}`);
  }
  if (suspectTableLayout) {
    modernPoints -= 6;
    modernNotes.push(`Possible table-based layout (${tableMatches.length} tables)`);
  }
  if (inlineStyleCount > 25) {
    modernPoints -= 5;
    modernNotes.push(`${inlineStyleCount} inline style= attributes`);
  } else if (inlineStyleCount > 10) {
    modernPoints -= 2;
    modernNotes.push(`${inlineStyleCount} inline style= attributes`);
  }
  if (!hasResponsiveCss) {
    modernPoints -= 4;
    modernNotes.push('No clear responsive CSS signals detected');
  }
  if (!hasCustomWebfonts) {
    modernPoints -= 2;
    modernNotes.push('No custom webfont link detected (may use system fonts)');
  }

  modernPoints = Math.max(0, modernPoints);
  uiScore += modernPoints;

  if (modernPoints >= 16) {
    designChecks.push({
      id: 'modern-design',
      label: 'Modern Design Signals',
      rating: 'good',
      score: `${modernPoints}/20`,
      detail: [
        headInfo.stylesheetCount > 0 ? `${headInfo.stylesheetCount} stylesheet(s)` : 'Inline CSS',
        hasCustomWebfonts ? 'custom webfonts' : 'system fonts',
        `${inlineStyleCount} inline styles`,
        foundDeprecated.length === 0 ? 'no deprecated tags' : foundDeprecated.join(', '),
      ].join(' • '),
    });
  } else if (modernPoints >= 10) {
    designChecks.push({
      id: 'modern-design',
      label: 'Modern Design Signals',
      rating: 'polish',
      score: `${modernPoints}/20`,
      detail: modernNotes.join(' • '),
    });
    designIssues.push({
      id: 'design-polish-needed',
      category: 'UI / Customer Attraction',
      severity: 'medium',
      title: 'Front-end styling shows signs of clutter or aging markup',
      explanation: `${modernNotes.join('. ')}. Excessive inline styling or missing modern typography makes sites harder to keep consistent across phones and desktops.`,
      recommendation:
        'Move repeated inline styles into a clean stylesheet and pair a legible modern webfont with responsive Flexbox/Grid rules.',
    });
  } else {
    designChecks.push({
      id: 'modern-design',
      label: 'Modern Design Signals',
      rating: 'outdated',
      score: `${modernPoints}/20`,
      detail: modernNotes.join(' • '),
    });
    designIssues.push({
      id: 'outdated-design-markup',
      category: 'UI / Customer Attraction',
      severity: 'high',
      title: 'Outdated HTML/CSS patterns detected',
      explanation: `${modernNotes.join('. ')}. Older markup patterns can make a website look dated and break awkwardly on modern mobile screens.`,
      recommendation:
        'Refresh the homepage with semantic HTML5, responsive CSS Grid/Flexbox, and modern web typography.',
    });
  }

  // ------------------------------------------------------------------
  // 4. Image Quality & Accessibility (15 pts)
  // ------------------------------------------------------------------
  const imgTags = bodyMarkup.match(/<img\b[^>]*>/gi) || [];
  const totalImages = imgTags.length;
  let missingAltCount = 0;
  let emptyAltCount = 0;
  let lazyCount = 0;

  for (const img of imgTags) {
    if (!hasAttribute(img, 'alt')) {
      missingAltCount += 1;
    } else {
      const altVal = getAttribute(img, 'alt');
      if (altVal === '') emptyAltCount += 1;
    }
    const loadingVal = (getAttribute(img, 'loading') || '').toLowerCase();
    if (loadingVal === 'lazy') lazyCount += 1;
  }

  // Below-the-fold images (excluding first 2 likely hero/logo images) benefit from loading="lazy".
  const expectedLazy = Math.max(0, totalImages - 2);
  const missingLazyCount = Math.max(0, expectedLazy - lazyCount);

  if (totalImages === 0) {
    uiScore += 10;
    designChecks.push({
      id: 'image-quality',
      label: 'Images & Accessibility',
      rating: 'polish',
      score: '10/15',
      detail: 'No <img> elements found (may rely on CSS backgrounds or SVG graphics).',
    });
  } else {
    let imgPoints = 15;
    if (missingAltCount > 0) {
      imgPoints -= Math.min(8, missingAltCount * 2);
    }
    if (expectedLazy >= 2 && lazyCount === 0) {
      imgPoints -= 5;
    } else if (missingLazyCount >= 3) {
      imgPoints -= 3;
    }
    imgPoints = Math.max(0, imgPoints);
    uiScore += imgPoints;

    const detail = `${totalImages} img(s) • ${missingAltCount} missing alt • ${lazyCount} lazy-loaded`;

    if (imgPoints >= 13) {
      designChecks.push({
        id: 'image-quality',
        label: 'Images & Accessibility',
        rating: 'good',
        score: `${imgPoints}/15`,
        detail,
      });
    } else {
      designChecks.push({
        id: 'image-quality',
        label: 'Images & Accessibility',
        rating: imgPoints >= 8 ? 'polish' : 'outdated',
        score: `${imgPoints}/15`,
        detail,
      });

      const problems = [];
      if (missingAltCount > 0) {
        problems.push(`${missingAltCount} of ${totalImages} image(s) lack alt text`);
      }
      if (expectedLazy >= 2 && missingLazyCount >= 2) {
        problems.push(`${missingLazyCount} lower-page image(s) could use loading="lazy"`);
      }

      designIssues.push({
        id: 'image-alt-lazy',
        category: 'UI / Customer Attraction',
        severity: missingAltCount >= 3 ? 'high' : 'medium',
        title: `Image accessibility & speed opportunities (${totalImages} images)`,
        explanation: `${problems.join(' and ')}. Alt text helps screen readers and Google image search, while lazy-loading speeds up mobile page load.`,
        recommendation:
          'Add concise descriptive alt="" text to meaningful images and set loading="lazy" on images below the fold.',
      });
    }
  }

  // ------------------------------------------------------------------
  // 5. Navigation Clutter (10 pts)
  // ------------------------------------------------------------------
  const navBlock = extractFirstBalancedBlock(bodyMarkup, 'nav');
  const headerBlock = navBlock ? null : extractFirstBalancedBlock(bodyMarkup, 'header');
  const navSource = navBlock ? '<nav>' : headerBlock ? '<header>' : null;
  const navLinkCount = navBlock
    ? countTopLevelNavLinks(navBlock)
    : headerBlock
      ? countTopLevelNavLinks(headerBlock)
      : 0;

  if (!navSource) {
    uiScore += 5;
    designChecks.push({
      id: 'nav-clutter',
      label: 'Navigation Clarity',
      rating: 'polish',
      score: '5/10',
      detail: 'No semantic <nav> or <header> block detected.',
    });
  } else if (navLinkCount <= 7) {
    uiScore += 10;
    designChecks.push({
      id: 'nav-clutter',
      label: 'Navigation Clarity',
      rating: 'good',
      score: '10/10',
      detail: `Clean ${navSource} with ${navLinkCount} top-level link(s).`,
    });
  } else if (navLinkCount <= 9) {
    uiScore += 7;
    designChecks.push({
      id: 'nav-clutter',
      label: 'Navigation Clarity',
      rating: 'polish',
      score: '7/10',
      detail: `${navSource} has ${navLinkCount} top-level links (ideal target is ≤ 7).`,
    });
    designIssues.push({
      id: 'nav-crowded',
      category: 'UI / Customer Attraction',
      severity: 'low',
      title: `Slightly crowded navigation bar (${navLinkCount} links)`,
      explanation:
        'When visitors see more than 7–8 top-level links, decision fatigue kicks in and key conversion links get lost.',
      recommendation:
        'Group secondary pages under one dropdown or footer column so the header stays focused on 5–7 core actions.',
    });
  } else {
    uiScore += 2;
    designChecks.push({
      id: 'nav-clutter',
      label: 'Navigation Clarity',
      rating: 'outdated',
      score: '2/10',
      detail: `${navSource} has ${navLinkCount} top-level links (overwhelming for quick scanning).`,
    });
    designIssues.push({
      id: 'nav-cluttered',
      category: 'UI / Customer Attraction',
      severity: 'medium',
      title: `Navigation bar is cluttered (${navLinkCount} top-level links)`,
      explanation:
        'A busy menu pulls attention away from your main offer and wraps awkwardly on laptops and tablets.',
      recommendation:
        'Trim the top menu to 5–7 essential items and reserve extra links for your footer or grouped dropdowns.',
    });
  }

  // ------------------------------------------------------------------
  // 6. Trust & Conversion Signals (15 pts)
  // ------------------------------------------------------------------
  const footerBlock = extractFirstBalancedBlock(bodyMarkup, 'footer');
  const hasFooter = Boolean(footerBlock && stripTagsToText(footerBlock).length > 15);
  const footerLinkCount = footerBlock ? (footerBlock.match(/<a\b/gi) || []).length : 0;

  let trustPoints = 0;
  const trustFound = [];
  const trustMissing = [];

  if (headInfo.hasOgTitle) {
    trustPoints += 4;
    trustFound.push('og:title');
  } else {
    trustMissing.push('og:title');
  }
  if (headInfo.hasOgImage) {
    trustPoints += 4;
    trustFound.push('og:image');
  } else {
    trustMissing.push('og:image');
  }
  if (headInfo.hasFavicon) {
    trustPoints += 3;
    trustFound.push('favicon');
  } else {
    trustMissing.push('favicon');
  }
  if (hasFooter) {
    trustPoints += 4;
    trustFound.push(footerLinkCount > 0 ? `footer (${footerLinkCount} links)` : 'footer');
  } else {
    trustMissing.push('<footer> structure');
  }

  uiScore += trustPoints;

  if (trustPoints >= 14) {
    designChecks.push({
      id: 'trust-signals',
      label: 'Trust & Social Signals',
      rating: 'good',
      score: `${trustPoints}/15`,
      detail: `Found: ${trustFound.join(', ')}.`,
    });
  } else {
    designChecks.push({
      id: 'trust-signals',
      label: 'Trust & Social Signals',
      rating: trustPoints >= 8 ? 'polish' : 'outdated',
      score: `${trustPoints}/15`,
      detail: `Missing: ${trustMissing.join(', ')}${trustFound.length ? ` • Found: ${trustFound.join(', ')}` : ''}.`,
    });
    designIssues.push({
      id: 'missing-trust-signals',
      category: 'UI / Customer Attraction',
      severity: trustPoints < 8 ? 'medium' : 'low',
      title: `Missing brand trust/sharing signals (${trustMissing.join(', ')})`,
      explanation:
        'Open Graph previews make shared links look polished on WhatsApp/LinkedIn/X, a favicon signals professionalism in browser tabs, and a structured footer anchors visitor trust.',
      recommendation: `Add the missing items (${trustMissing.join(', ')}) so your brand looks sharp wherever people discover or share it.`,
    });
  }

  uiScore = Math.max(0, Math.min(100, Math.round(uiScore)));
  const uiGrade = uiScore >= 80 ? 'Good' : uiScore >= 55 ? 'Needs Polish' : 'Outdated';

  return {
    uiScore,
    uiGrade,
    designChecks,
    designIssues,
    metrics: {
      h1Count,
      primaryH1Length,
      ctaMatches: ctaLabels,
      inlineStyleCount,
      deprecatedTags: foundDeprecated,
      tableCount: tableMatches.length,
      hasCustomWebfonts,
      hasResponsiveCss,
      totalImages,
      missingAltCount,
      emptyAltCount,
      lazyImages: lazyCount,
      navSource,
      navLinkCount,
      hasOgTitle: headInfo.hasOgTitle,
      hasOgImage: headInfo.hasOgImage,
      hasFavicon: headInfo.hasFavicon,
      hasFooter,
    },
  };
}

/**
 * Computes transparent HTML-heuristic fallback scores when Google PageSpeed Insights is unreachable.
 */
function buildHeuristicPageSpeedFallback(loadTimeMs, uiAudit, techSummary) {
  let perf = 85;
  if (loadTimeMs > 2500) perf = 42;
  else if (loadTimeMs > 1500) perf = 58;
  else if (loadTimeMs > 800) perf = 76;
  else if (loadTimeMs < 350) perf = 94;

  const { totalImages, lazyImages, inlineStyleCount } = uiAudit.metrics;
  if (totalImages >= 5 && lazyImages === 0) perf -= 10;
  if (inlineStyleCount > 25) perf -= 5;
  perf = Math.max(20, Math.min(99, Math.round(perf)));

  let a11y = 90;
  if (!techSummary.hasViewport) a11y -= 20;
  if (uiAudit.metrics.h1Count === 0) a11y -= 15;
  if (uiAudit.metrics.missingAltCount > 0) {
    a11y -= Math.min(25, uiAudit.metrics.missingAltCount * 5);
  }
  a11y = Math.max(25, Math.min(99, Math.round(a11y)));

  let seo = 92;
  if (!techSummary.hasDescription) seo -= 22;
  if (!techSummary.hasViewport) seo -= 18;
  if (!techSummary.isHttps) seo -= 15;
  if (uiAudit.metrics.h1Count === 0) seo -= 15;
  if (!uiAudit.metrics.hasOgTitle) seo -= 6;
  seo = Math.max(25, Math.min(99, Math.round(seo)));

  return {
    available: false,
    source: 'html-heuristic',
    label: 'HTML Heuristic Estimate',
    reason: null,
    strategy: 'mobile',
    scores: {
      performance: perf,
      accessibility: a11y,
      seo,
    },
  };
}

/**
 * Calls Google's public unauthenticated PageSpeed Insights API (mobile strategy).
 * Gracefully falls back to HTML heuristic scores if rate-limited, blocked, or timed out.
 */
async function fetchPageSpeedInsights(targetUrl, fallbackScores) {
  const endpoint = new URL('https://www.googleapis.com/pagespeedonline/v5/runPagespeed');
  endpoint.searchParams.set('url', targetUrl);
  endpoint.searchParams.set('strategy', 'mobile');
  endpoint.searchParams.append('category', 'performance');
  endpoint.searchParams.append('category', 'accessibility');
  endpoint.searchParams.append('category', 'seo');

  try {
    const response = await fetch(endpoint.href, {
      method: 'GET',
      signal: AbortSignal.timeout(PAGESPEED_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json',
      },
    });

    if (!response.ok) {
      await response.body?.cancel();
      const note =
        response.status === 429
          ? 'Google PageSpeed rate limit reached (HTTP 429) — showing HTML heuristic estimates.'
          : `Google PageSpeed returned HTTP ${response.status} — showing HTML heuristic estimates.`;
      return {
        ...fallbackScores,
        reason: note,
      };
    }

    const data = await response.json();
    const cats = data?.lighthouseResult?.categories;
    const perf = cats?.performance?.score;
    const a11y = cats?.accessibility?.score;
    const seo = cats?.seo?.score;

    if (typeof perf !== 'number' && typeof a11y !== 'number' && typeof seo !== 'number') {
      return {
        ...fallbackScores,
        reason: 'Google PageSpeed response was incomplete — showing HTML heuristic estimates.',
      };
    }

    return {
      available: true,
      source: 'google-pagespeed',
      label: 'Google PageSpeed Insights (Mobile)',
      reason: null,
      strategy: 'mobile',
      scores: {
        performance: typeof perf === 'number' ? Math.round(perf * 100) : fallbackScores.scores.performance,
        accessibility: typeof a11y === 'number' ? Math.round(a11y * 100) : fallbackScores.scores.accessibility,
        seo: typeof seo === 'number' ? Math.round(seo * 100) : fallbackScores.scores.seo,
      },
    };
  } catch (err) {
    const isTimeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return {
      ...fallbackScores,
      reason: isTimeout
        ? 'Google PageSpeed timed out — showing HTML heuristic estimates.'
        : 'Google PageSpeed unreachable — showing HTML heuristic estimates.',
    };
  }
}

/**
 * Builds a polite, customer-focused outreach email leading with high-impact UI/conversion wins.
 */
function buildOutreachEmail(siteUrl, uiScore, designIssues, technicalIssues) {
  let hostname;
  try {
    hostname = new URL(siteUrl).hostname.replace(/^www\./, '');
  } catch {
    hostname = siteUrl;
  }

  if (designIssues.length === 0 && technicalIssues.length === 0) {
    return [
      `Subject: Quick compliment on ${hostname}`,
      '',
      'Hi there,',
      '',
      `I took a quick, passive look at the public homepage for ${hostname} and it scored ${uiScore}/100 on our UI & customer-attraction check — clean hero clarity, strong polish, and tidy browser hygiene across the board.`,
      '',
      'Great work keeping the experience sharp for visitors!',
      '',
      'Best,',
      '[Your Name]',
    ].join('\n');
  }

  const designBullets = {
    'missing-h1': 'Adding a clear main headline right at the top so new visitors instantly understand what you offer',
    'weak-h1-clarity': 'Tightening the main hero headline so the value proposition reads effortlessly at a glance',
    'missing-cta': 'Placing a prominent action button near the top of the page to guide interested visitors to take the next step',
    'design-polish-needed': 'Cleaning up repeated inline styles and refreshing typography so the layout feels sharper across phones and desktops',
    'outdated-design-markup': 'Modernizing older layout markup into clean responsive HTML/CSS for a fresher, mobile-ready first impression',
    'image-alt-lazy': 'Adding image alt descriptions and lazy-loading lower-page visuals to boost mobile speed and accessibility',
    'nav-crowded': 'Trimming the top navigation menu slightly so visitors spot your key offer faster',
    'nav-cluttered': 'Simplifying the busy header menu to 5–7 focused links so visitors do not feel overwhelmed',
    'missing-trust-signals': 'Adding link-preview tags (Open Graph) and/or a clearer footer & favicon so shared links look crisp and trustworthy',
  };

  const techNoteMap = {
    'no-https-redirect': 'forcing HTTPS',
    'missing-hsts': 'HSTS header',
    'missing-clickjacking-header': 'frame-protection header',
    'missing-viewport': 'mobile viewport tag',
    'missing-meta-description': 'search meta description',
    'slow-initial-html': 'faster initial server response',
  };

  // Sort high severity design wins first.
  const severityRank = { high: 0, medium: 1, low: 2 };
  const topDesign = [...designIssues]
    .sort((a, b) => (severityRank[a.severity] ?? 3) - (severityRank[b.severity] ?? 3))
    .slice(0, 3);

  const lines = [
    `Subject: A few quick ideas to win more visitors on ${hostname}`,
    '',
    'Hi there,',
    '',
    `I took a quick, passive look at ${hostname} from a first-time visitor's perspective (zero invasive scanning — just checking the public homepage). You already have a great foundation, and a few simple design & UX tweaks could help turn even more visitors into enquiries:`,
    '',
  ];

  if (topDesign.length > 0) {
    for (const issue of topDesign) {
      lines.push(`- ${designBullets[issue.id] || issue.title}`);
    }
  } else {
    for (const issue of technicalIssues.slice(0, 3)) {
      lines.push(`- ${issue.title}`);
    }
  }

  if (topDesign.length > 0 && technicalIssues.length > 0) {
    const shortTech = technicalIssues
      .slice(0, 2)
      .map((t) => techNoteMap[t.id] || t.title)
      .join(' and ');
    lines.push('');
    lines.push(
      `There are also a couple of quick behind-the-scenes polish items (like adding a ${shortTech}).`
    );
  }

  lines.push('');
  lines.push(
    'If you are interested, I would be happy to send over a concise 1-page visual checklist with practical steps your team can apply right away — no pressure at all.'
  );
  lines.push('');
  lines.push('Best,');
  lines.push('[Your Name]');

  return lines.join('\n');
}

/**
 * Executes the full passive audit pipeline for a single URL.
 */
async function runPassiveAudit(rawUrl) {
  const checkedAt = new Date().toISOString();
  const targetUrl = await validateAndNormalizeUrl(rawUrl);

  // Guardrail 2: Always check robots.txt FIRST.
  const robots = await checkRobotsTxt(targetUrl);
  if (!robots.allowed) {
    return {
      url: targetUrl.href,
      finalUrl: null,
      status: 'skipped',
      httpStatus: null,
      loadTimeMs: null,
      skipped: true,
      reason: robots.reason,
      checkedAt,
      userAgent: USER_AGENT,
      robots: {
        url: robots.url,
        status: robots.status,
        allowed: false,
        rule: robots.rule,
      },
      uiScore: null,
      uiGrade: null,
      pageSpeed: null,
      technicalChecks: [],
      designChecks: [],
      technicalIssues: [],
      designIssues: [],
      checks: [],
      issueCount: 0,
      issues: [],
      outreachEmail: null,
    };
  }

  // Guardrail 3: Exactly ONE GET request to the target page.
  const startTime = process.hrtime.bigint();
  let response;
  try {
    response = await fetch(targetUrl.href, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1',
      },
    });
  } catch (err) {
    const isTimeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new Error(
      isTimeout
        ? 'The site did not respond within the 10-second timeout.'
        : `Could not reach ${targetUrl.hostname} (${err.message || 'network error'}).`
    );
  }

  const endTime = process.hrtime.bigint();
  const loadTimeMs = Math.round(Number(endTime - startTime) / 1e6);
  const finalUrl = response.url || targetUrl.href;
  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  const isHtml = contentType.includes('text/html') || contentType.includes('application/xhtml+xml');

  const html = isHtml ? await readTextLimited(response, MAX_HTML_BYTES) : '';
  if (!isHtml) {
    await response.body?.cancel();
  }

  const hsts = response.headers.get('strict-transport-security');
  const xFrameOptions = response.headers.get('x-frame-options');
  const csp = response.headers.get('content-security-policy');
  const hasCspFrameAncestors = Boolean(csp && /frame-ancestors\b/i.test(csp));
  const hasCsp = Boolean(csp && csp.trim().length > 0);
  const finalIsHttps = finalUrl.startsWith('https://');
  const requestedHttp = targetUrl.protocol === 'http:';

  const headInfo = isHtml
    ? inspectHeadTags(html)
    : {
        hasViewport: false,
        viewportContent: null,
        hasDescription: false,
        descriptionLength: 0,
        hasOgTitle: false,
        hasOgImage: false,
        hasOgDescription: false,
        hasFavicon: false,
        hasStylesheet: false,
        stylesheetCount: 0,
        hasWebfontLink: false,
      };

  const technicalChecks = [];
  const technicalIssues = [];

  // 1. HTTPS / SSL redirect check
  if (finalIsHttps) {
    technicalChecks.push({
      id: 'https',
      label: 'HTTPS / SSL',
      status: 'pass',
      rating: 'good',
      detail: requestedHttp
        ? 'Redirected cleanly from HTTP to HTTPS.'
        : 'Served over HTTPS (single GET check; no extra HTTP probe sent).',
    });
  } else {
    technicalChecks.push({
      id: 'https',
      label: 'HTTPS / SSL',
      status: 'issue',
      rating: 'outdated',
      detail: 'Final response was served over plain HTTP instead of HTTPS.',
    });
    technicalIssues.push({
      id: 'no-https-redirect',
      category: 'Technical Hygiene',
      severity: 'medium',
      title: 'Page did not use or redirect to HTTPS',
      explanation:
        'Visitors who load this address over HTTP do not automatically land on an encrypted HTTPS connection. Modern browsers display a "Not secure" label on plain HTTP pages.',
      recommendation:
        "Enable an SSL/TLS certificate (for example, via your host or Let's Encrypt) and redirect HTTP requests to HTTPS.",
    });
  }

  // 2. Strict-Transport-Security header
  if (hsts) {
    technicalChecks.push({
      id: 'hsts',
      label: 'Strict-Transport-Security',
      status: 'pass',
      rating: 'good',
      detail: `Present (${hsts}).`,
    });
  } else {
    technicalChecks.push({
      id: 'hsts',
      label: 'Strict-Transport-Security',
      status: 'issue',
      rating: 'polish',
      detail: 'Header not set on the homepage response.',
    });
    technicalIssues.push({
      id: 'missing-hsts',
      category: 'Technical Hygiene',
      severity: 'low',
      title: 'Missing Strict-Transport-Security (HSTS) header',
      explanation:
        'HSTS is a standard response header that tells browsers to remember to connect via HTTPS on future visits. It is a common best-practice polish item.',
      recommendation:
        'Once HTTPS works reliably across your site, add a Strict-Transport-Security header on your server or CDN.',
    });
  }

  // 3. X-Frame-Options / Content-Security-Policy check
  if (xFrameOptions || hasCspFrameAncestors || hasCsp) {
    const parts = [];
    if (xFrameOptions) parts.push(`X-Frame-Options: ${xFrameOptions}`);
    if (hasCspFrameAncestors) parts.push('CSP frame-ancestors set');
    else if (hasCsp) parts.push('Content-Security-Policy set');

    technicalChecks.push({
      id: 'frame-csp',
      label: 'X-Frame-Options / CSP',
      status: 'pass',
      rating: 'good',
      detail: parts.join(' • '),
    });
  } else {
    technicalChecks.push({
      id: 'frame-csp',
      label: 'X-Frame-Options / CSP',
      status: 'issue',
      rating: 'polish',
      detail: 'Neither X-Frame-Options nor Content-Security-Policy was set.',
    });
    technicalIssues.push({
      id: 'missing-clickjacking-header',
      category: 'Technical Hygiene',
      severity: 'low',
      title: 'Missing X-Frame-Options / Content-Security-Policy header',
      explanation:
        'These response headers let a website tell browsers which other pages are allowed to embed it in a frame and which resources can load.',
      recommendation:
        'Consider adding X-Frame-Options: SAMEORIGIN or a simple Content-Security-Policy header with frame-ancestors.',
    });
  }

  // 4. Mobile viewport meta tag
  if (!isHtml) {
    technicalChecks.push({
      id: 'viewport',
      label: 'Mobile Viewport Meta',
      status: 'na',
      rating: 'na',
      detail: `Skipped — response Content-Type was "${contentType || 'unknown'}", not HTML.`,
    });
  } else if (headInfo.hasViewport) {
    technicalChecks.push({
      id: 'viewport',
      label: 'Mobile Viewport Meta',
      status: 'pass',
      rating: 'good',
      detail: headInfo.viewportContent,
    });
  } else {
    technicalChecks.push({
      id: 'viewport',
      label: 'Mobile Viewport Meta',
      status: 'issue',
      rating: 'outdated',
      detail: 'No <meta name="viewport"> tag found in the page head.',
    });
    technicalIssues.push({
      id: 'missing-viewport',
      category: 'Technical Hygiene',
      severity: 'medium',
      title: 'Missing mobile viewport meta tag',
      explanation:
        'Without a viewport meta tag, phones often zoom out and show a tiny desktop layout that forces visitors to pinch and zoom.',
      recommendation:
        'Add <meta name="viewport" content="width=device-width, initial-scale=1"> inside the page <head>.',
    });
  }

  // 5. Meta description tag
  if (!isHtml) {
    technicalChecks.push({
      id: 'meta-description',
      label: 'Meta Description',
      status: 'na',
      rating: 'na',
      detail: 'Skipped — non-HTML response.',
    });
  } else if (headInfo.hasDescription) {
    technicalChecks.push({
      id: 'meta-description',
      label: 'Meta Description',
      status: 'pass',
      rating: 'good',
      detail: `Present (${headInfo.descriptionLength} characters).`,
    });
  } else {
    technicalChecks.push({
      id: 'meta-description',
      label: 'Meta Description',
      status: 'issue',
      rating: 'polish',
      detail: 'No non-empty <meta name="description"> tag found in the page head.',
    });
    technicalIssues.push({
      id: 'missing-meta-description',
      category: 'Technical Hygiene',
      severity: 'low',
      title: 'Missing meta description tag',
      explanation:
        'A meta description gives search engines and link previews a short, helpful summary of what the page is about instead of leaving them to guess.',
      recommendation:
        'Add a clear 1–2 sentence <meta name="description" content="..."> tag inside the <head> section.',
    });
  }

  // 6. Initial HTML response time
  if (loadTimeMs > SLOW_HTML_THRESHOLD_MS) {
    technicalChecks.push({
      id: 'load-time',
      label: 'Initial Response Time',
      status: 'issue',
      rating: 'outdated',
      detail: `${loadTimeMs} ms (above ${SLOW_HTML_THRESHOLD_MS} ms comfort target).`,
    });
    technicalIssues.push({
      id: 'slow-initial-html',
      category: 'Technical Hygiene',
      severity: 'medium',
      title: `Slow initial HTML response (${loadTimeMs} ms)`,
      explanation:
        `The server took ${loadTimeMs} ms to return the initial response headers. Faster initial responses help pages feel crisp right after someone clicks a link.`,
      recommendation:
        'Review homepage caching, CDN edge caching, or server-side work performed before sending the first bytes.',
    });
  } else {
    technicalChecks.push({
      id: 'load-time',
      label: 'Initial Response Time',
      status: 'pass',
      rating: loadTimeMs < 600 ? 'good' : 'polish',
      detail: `${loadTimeMs} ms (within ${SLOW_HTML_THRESHOLD_MS} ms target).`,
    });
  }

  // Visual, UX & Customer Attraction checks (HTML/CSS heuristics from the same single GET response)
  const uiAudit = isHtml
    ? runDesignAndUxAudit(html, headInfo)
    : {
        uiScore: 0,
        uiGrade: 'Outdated',
        designChecks: [
          {
            id: 'non-html',
            label: 'HTML Design Audit',
            rating: 'na',
            score: '0/100',
            detail: 'Skipped — response was not HTML.',
          },
        ],
        designIssues: [],
        metrics: {
          h1Count: 0,
          primaryH1Length: 0,
          ctaMatches: [],
          inlineStyleCount: 0,
          deprecatedTags: [],
          tableCount: 0,
          hasCustomWebfonts: false,
          hasResponsiveCss: false,
          totalImages: 0,
          missingAltCount: 0,
          emptyAltCount: 0,
          lazyImages: 0,
          navSource: null,
          navLinkCount: 0,
          hasOgTitle: false,
          hasOgImage: false,
          hasFavicon: false,
          hasFooter: false,
        },
      };

  // Optional Google PageSpeed Insights API (calls Google, NOT the audited site — single GET rule preserved!)
  const heuristicFallback = buildHeuristicPageSpeedFallback(loadTimeMs, uiAudit, {
    hasViewport: headInfo.hasViewport,
    hasDescription: headInfo.hasDescription,
    isHttps: finalIsHttps,
  });
  const pageSpeed = isHtml
    ? await fetchPageSpeedInsights(finalUrl, heuristicFallback)
    : heuristicFallback;

  const checks = [...technicalChecks, ...uiAudit.designChecks];
  const issues = [...uiAudit.designIssues, ...technicalIssues];
  const outreachEmail = buildOutreachEmail(
    finalUrl,
    uiAudit.uiScore,
    uiAudit.designIssues,
    technicalIssues
  );

  return {
    url: targetUrl.href,
    finalUrl,
    status: 'completed',
    httpStatus: response.status,
    loadTimeMs,
    skipped: false,
    reason: null,
    checkedAt,
    userAgent: USER_AGENT,
    robots: {
      url: robots.url,
      status: robots.status,
      allowed: true,
      rule: robots.rule,
    },
    uiScore: uiAudit.uiScore,
    uiGrade: uiAudit.uiGrade,
    uiMetrics: uiAudit.metrics,
    pageSpeed,
    technicalChecks,
    designChecks: uiAudit.designChecks,
    technicalIssues,
    designIssues: uiAudit.designIssues,
    checks,
    issueCount: issues.length,
    issues,
    outreachEmail,
  };
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;

    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_REQUEST_BODY_BYTES) {
        req.destroy();
        reject(new Error('Request payload is too large.'));
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body. Send { "url": "https://example.com" }.'));
      }
    });

    req.on('error', (err) => reject(err));
  });
}

function serveStaticFile(reqPath, res) {
  const normalized = reqPath === '/' ? '/index.html' : reqPath;
  const resolvedPath = path.resolve(PUBLIC_DIR, `.${normalized}`);

  if (
    !resolvedPath.startsWith(PUBLIC_DIR + path.sep) &&
    resolvedPath !== path.join(PUBLIC_DIR, 'index.html')
  ) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }

  fs.readFile(resolvedPath, (err, content) => {
    if (err) {
      if (err.code === 'ENOENT') {
        sendJson(res, 404, { error: 'Not found' });
        return;
      }
      sendJson(res, 500, { error: 'Failed to read static file.' });
      return;
    }

    const ext = path.extname(resolvedPath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': content.length,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy':
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' https://athar-agent-01.app.n8n.cloud; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    });
    res.end(content);
  });
}

const server = http.createServer(async (req, res) => {
  const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = reqUrl.pathname;

  if (req.method === 'POST' && pathname === '/api/audit') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, {
        url: null,
        status: 'error',
        loadTimeMs: null,
        skipped: false,
        reason: err.message,
        issueCount: 0,
        issues: [],
        outreachEmail: null,
      });
      return;
    }

    try {
      const result = await runPassiveAudit(body.url);
      sendJson(res, 200, result);
    } catch (err) {
      sendJson(res, 400, {
        url: typeof body.url === 'string' ? body.url.trim() : null,
        status: 'error',
        loadTimeMs: null,
        skipped: false,
        reason: err.message || 'Audit could not be completed.',
        issueCount: 0,
        issues: [],
        outreachEmail: null,
      });
    }
    return;
  }

  if (req.method === 'GET' && pathname === '/api/health') {
    sendJson(res, 200, {
      ok: true,
      name: 'SiteCheck Passive Auditor',
      userAgent: USER_AGENT,
      timeoutMs: REQUEST_TIMEOUT_MS,
      pageSpeedTimeoutMs: PAGESPEED_TIMEOUT_MS,
    });
    return;
  }

  if (req.method === 'GET') {
    serveStaticFile(pathname, res);
    return;
  }

  sendJson(res, 405, { error: 'Method not allowed' });
});

server.listen(PORT, HOST, () => {
  console.log(`SiteCheck Passive Auditor running at http://${HOST}:${PORT}`);
  console.log(`Guardrails active: passive-only, robots.txt first, 1 GET/site, 10s timeout, zero PII`);
});
