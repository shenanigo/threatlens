// ThreatLens — CTI Feed Aggregator
// Vercel serverless function

// ─── Rate Limiting ───────────────────────────────────────────────────────────

const rateLimitStore = new Map();

function checkRateLimit(ip, maxRequests = 5, windowMs = 60 * 1000) {
  const now = Date.now();
  const key = ip;

  if (!rateLimitStore.has(key)) {
    rateLimitStore.set(key, { requests: 1, resetTime: now + windowMs });
    return true;
  }

  const data = rateLimitStore.get(key);

  if (now > data.resetTime) {
    rateLimitStore.set(key, { requests: 1, resetTime: now + windowMs });
    return true;
  }

  if (data.requests >= maxRequests) {
    return false;
  }

  data.requests++;
  return true;
}

// ─── helpers ────────────────────────────────────────────────────────────────

// A 404 page parses as zero items without any error, so check the status
async function get(url, options = {}) {
  const res = await fetch(url, { ...options, signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res;
}

function parseRSS(text, source, severityFn, tagsFn, limit = 8) {
  const items = [...text.matchAll(/<item>([\s\S]*?)<\/item>/g)].slice(0, limit);
  return items.map(([, item]) => {
    const get = tag => (item.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`)) || [])[1]
      ?.replace(/<!\[CDATA\[|\]\]>/g, "").replace(/<[^>]+>/g, "").trim() || "";
    const title   = get("title");
    const desc    = get("description");
    const link    = get("link") || get("guid");
    const pubDate = get("pubDate");
    if (!title) return null;
    return {
      title,
      summary:  desc.length > 240 ? desc.slice(0, 240) + "…" : desc,
      severity: severityFn ? severityFn(title, desc) : "medium",
      source,
      tags:     tagsFn ? tagsFn(title, desc) : [],
      date:     pubDate ? new Date(pubDate).toISOString().split("T")[0] : "",
      url:      link,
    };
  }).filter(Boolean);
}

function guessSeverity(title, desc) {
  const t = (title + " " + desc).toLowerCase();
  if (/zero.?day|actively exploit|critical|ransomware|nation.state|apt|remote code exec/i.test(t)) return "critical";
  if (/high.sever|rce|privilege esc|data breach|backdoor|worm/i.test(t)) return "high";
  if (/vulnerab|patch|advisory|malware|phish/i.test(t)) return "medium";
  return "low";
}

// ─── CISA KEV ───────────────────────────────────────────────────────────────

async function fetchCISA() {
  const res  = await get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
  const data = await res.json();
  return data.vulnerabilities.slice(0, 12).map(v => ({
    title:    `${v.cveID} — ${v.vendorProject} ${v.product}`,
    summary:  v.shortDescription || v.vulnerabilityName,
    severity: "high",
    source:   "CISA",
    tags:     [v.vendorProject, "KEV"].filter(Boolean),
    date:     v.dateAdded,
    url:      `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
  }));
}

// ─── NVD Critical CVEs ──────────────────────────────────────────────────────

async function fetchNVD() {
  const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().split(".")[0] + ".000";
  const now   = new Date().toISOString().split(".")[0] + ".000";
  const res   = await get(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${since}&pubEndDate=${now}&cvssV3Severity=CRITICAL`,
    { headers: { "User-Agent": "ThreatLens/1.0" } }
  );
  const data = await res.json();
  // NVD returns oldest first, so sort before cutting to 10
  const newest = (data.vulnerabilities || [])
    .sort((a, b) => new Date(b.cve.published) - new Date(a.cve.published))
    .slice(0, 10);
  return newest.map(({ cve }) => {
    const desc    = cve.descriptions?.find(d => d.lang === "en")?.value || "";
    const metrics = cve.metrics?.cvssMetricV31?.[0]?.cvssData || cve.metrics?.cvssMetricV30?.[0]?.cvssData || {};
    const score   = metrics.baseScore || 0;
    return {
      title:    cve.id + (cve.weaknesses?.[0]?.description?.[0]?.value ? ` — ${cve.weaknesses[0].description[0].value}` : ""),
      summary:  desc.length > 240 ? desc.slice(0, 240) + "…" : desc,
      severity: score >= 9 ? "critical" : score >= 7 ? "high" : "medium",
      source:   "NVD",
      tags:     ["CVE", "CRITICAL", metrics.attackVector].filter(Boolean),
      date:     cve.published?.split("T")[0] || "",
      url:      `https://nvd.nist.gov/vuln/detail/${cve.id}`,
    };
  });
}

// ─── SANS ISC ───────────────────────────────────────────────────────────────

async function fetchSANS() {
  const res  = await get("https://isc.sans.edu/rssfeed.xml", { headers: { "User-Agent": "ThreatLens/1.0" } });
  const text = await res.text();
  return parseRSS(text, "SANS", guessSeverity, () => ["ISC", "Diary"], 8);
}

// ─── Google TAG ─────────────────────────────────────────────────────────────

async function fetchGoogleTAG() {
  const res  = await get("https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", { headers: { "User-Agent": "ThreatLens/1.0" } });
  // Descriptions are escaped HTML: unescape the tags so parseRSS can strip them, and drop the author line
  const text = (await res.text()).replace(/<description>([\s\S]*?)<\/description>/g, (_, d) => {
    const html = d.replace(/&lt;/g, "<").replace(/&gt;/g, ">")
      .replace(/<p>(?:(?!<\/p>)[\s\S])*?Written by:[\s\S]*?<\/p>/, "")
      .replace(/<h\d[\s\S]*?<\/h\d>/g, "")
      .replace(/<[^>]+>/g, "")
      .replace(/&(?:amp;)?nbsp;/g, " ")
      .replace(/\s+/g, " ");
    return `<description>${html}</description>`;
  });
  return parseRSS(text, "GTAG", guessSeverity, (t, d) => {
    const tags = ["APT", "Google TAG"];
    if (/ransomware/i.test(t+d)) tags.push("ransomware");
    if (/phish/i.test(t+d)) tags.push("phishing");
    return tags;
  }, 6);
}

// ─── BleepingComputer ────────────────────────────────────────────────────────

async function fetchBleepingComputer() {
  const res  = await get("https://www.bleepingcomputer.com/feed/", { headers: { "User-Agent": "ThreatLens/1.0" } });
  const text = await res.text();
  return parseRSS(text, "BLEEPING", guessSeverity, (t, d) => {
    const tags = [];
    if (/ransomware/i.test(t+d)) tags.push("ransomware");
    if (/breach/i.test(t+d))     tags.push("breach");
    if (/vulnerab|CVE/i.test(t+d)) tags.push("vulnerability");
    if (/phish/i.test(t+d))      tags.push("phishing");
    return tags.length ? tags : ["news"];
  }, 8);
}

// ─── Cisco Talos ─────────────────────────────────────────────────────────────

async function fetchTalos() {
  const res  = await get("https://blog.talosintelligence.com/rss/", { headers: { "User-Agent": "ThreatLens/1.0" } });
  const text = await res.text();
  return parseRSS(text, "TALOS", guessSeverity, () => ["Cisco", "Talos"], 6);
}

// ─── Microsoft Security Blog ─────────────────────────────────────────────────

async function fetchMicrosoft() {
  const res  = await get("https://www.microsoft.com/en-us/security/blog/feed/", { headers: { "User-Agent": "ThreatLens/1.0" } });
  const text = await res.text();
  return parseRSS(text, "MSFT", guessSeverity, (t, d) => {
    const tags = ["Microsoft"];
    if (/windows/i.test(t+d))  tags.push("Windows");
    if (/azure/i.test(t+d))    tags.push("Azure");
    if (/defender/i.test(t+d)) tags.push("Defender");
    return tags;
  }, 6);
}

// ─── NCSC Switzerland Security Hub ──────────────────────────────────────────

async function fetchNCSC() {
  const res  = await get(
    "https://security-hub.ncsc.admin.ch/api/posts/dashboard?pageIndex=0&pageSize=10",
    { headers: { "User-Agent": "ThreatLens/1.0" } }
  );
  const data = await res.json();
  return (data.items || []).map(item => ({
    title:    item.title || `NCSC Advisory #${item.id}`,
    summary:  item.summary || "",
    severity: guessSeverity(item.title || "", item.summary || ""),
    source:   "NCSC-CH",
    tags:     ["Switzerland", "NCSC", item.tlpStatus].filter(Boolean),
    date:     item.created?.split("T")[0] || "",
    url:      `https://security-hub.ncsc.admin.ch/#/posts/${item.id}`,
  }));
}

// ─── Aggregation (used by /api/feeds and /api/rss) ──────────────────────────

export { checkRateLimit };

const FEEDS = [
  ["CISA", fetchCISA],
  ["NVD", fetchNVD],
  ["SANS", fetchSANS],
  ["GTAG", fetchGoogleTAG],
  ["BLEEPING", fetchBleepingComputer],
  ["TALOS", fetchTalos],
  ["MSFT", fetchMicrosoft],
  ["NCSC-CH", fetchNCSC],
];

// ok: returned items. empty: answered but nothing parsed. failed: request or parsing threw
function feedStatus(source, result) {
  if (result.status === "rejected") {
    console.error(`${source} failed:`, result.reason?.message);
    return { source, status: "failed", count: 0, latest: "", error: String(result.reason?.message || "unknown error") };
  }
  const items = result.value;
  const latest = items.map(t => t.date || "").sort().pop() || "";
  return { source, status: items.length ? "ok" : "empty", count: items.length, latest };
}

// Don't keep a broken result in the CDN for six hours
export function cacheHeader(feeds) {
  return feeds.every(f => f.status === "ok") ? "s-maxage=21600" : "s-maxage=600";
}

export async function getThreats() {
    const results = await Promise.allSettled(FEEDS.map(([, load]) => load()));
    const feeds = results.map((r, i) => feedStatus(FEEDS[i][0], r));

    const threats = results
      .flatMap(r => r.status === "fulfilled" ? r.value : [])
      .sort((a, b) => {
        const order = { critical: 0, high: 1, medium: 2, low: 3 };
        return (order[a.severity] ?? 3) - (order[b.severity] ?? 3);
      });

    const stats = {
      total:    threats.length,
      critical: threats.filter(t => t.severity === "critical").length,
      high:     threats.filter(t => t.severity === "high").length,
      medium:   threats.filter(t => t.severity === "medium").length,
      low:      threats.filter(t => t.severity === "low").length,
    };

    const sourcesUsed = [...new Set(threats.map(t => t.source))];

    return { threats, stats, sourcesUsed, feeds, generatedAt: new Date().toISOString() };
}
