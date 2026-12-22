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
  try {
    const res  = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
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
  } catch (e) { console.error("CISA failed:", e.message); return []; }
}

// ─── NVD Critical CVEs ──────────────────────────────────────────────────────

async function fetchNVD() {
  try {
    const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString().split(".")[0] + ".000";
    const now   = new Date().toISOString().split(".")[0] + ".000";
    const res   = await fetch(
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
  } catch (e) { console.error("NVD failed:", e.message); return []; }
}

// ─── SANS ISC ───────────────────────────────────────────────────────────────

async function fetchSANS() {
  try {
    const res  = await fetch("https://isc.sans.edu/rssfeed_small.xml", { headers: { "User-Agent": "ThreatLens/1.0" } });
    const text = await res.text();
    return parseRSS(text, "SANS", guessSeverity, () => ["ISC", "Diary"], 8);
  } catch (e) { console.error("SANS failed:", e.message); return []; }
}

// ─── MalwareBazaar (abuse.ch) — no auth needed for recent samples ────────────

async function fetchMalwareBazaar() {
  try {
    const res  = await fetch("https://mb-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body:   "query=get_recent&selector=time",
    });
    const data = await res.json();
    return (data.data || []).slice(0, 8).map(s => ({
      title:    `${s.signature || s.file_type?.toUpperCase() || "Unknown"} sample — ${s.sha256_hash?.slice(0, 12)}…`,
      summary:  `New malware sample uploaded to MalwareBazaar. Type: ${s.file_type}, Size: ${s.file_size} bytes. Tags: ${(s.tags || []).join(", ") || "none"}.`,
      severity: "high",
      source:   "MBAZ",
      tags:     [...(s.tags || []).slice(0, 3), s.file_type].filter(Boolean),
      date:     s.first_seen?.split(" ")[0] || "",
      url:      `https://bazaar.abuse.ch/sample/${s.sha256_hash}/`,
    }));
  } catch (e) { console.error("MalwareBazaar failed:", e.message); return []; }
}

// ─── URLhaus (abuse.ch) — recent malware URLs ────────────────────────────────

async function fetchURLhaus() {
  try {
    const res  = await fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/10/", {
      method: "GET",
      headers: { "User-Agent": "ThreatLens/1.0" },
    });
    const data = await res.json();
    return (data.urls || []).slice(0, 8).map(u => ({
      title:    `Malware URL: ${u.host || u.url?.split("/")[2] || "unknown host"}`,
      summary:  `Active malware distribution URL detected. Threat: ${u.threat || "malware_download"}. Tags: ${(u.tags || []).join(", ") || "none"}. Status: ${u.url_status}.`,
      severity: u.url_status === "online" ? "critical" : "high",
      source:   "URLHAUS",
      tags:     [...(u.tags || []).slice(0, 3), "malware-url"].filter(Boolean),
      date:     u.date_added?.split(" ")[0] || "",
      url:      u.urlhaus_reference || "https://urlhaus.abuse.ch",
    }));
  } catch (e) { console.error("URLhaus failed:", e.message); return []; }
}

// ─── Google TAG ─────────────────────────────────────────────────────────────

async function fetchGoogleTAG() {
  try {
    const res  = await fetch("https://blog.google/threat-analysis-group/rss/", { headers: { "User-Agent": "ThreatLens/1.0" } });
    const text = await res.text();
    return parseRSS(text, "GTAG", guessSeverity, (t, d) => {
      const tags = ["APT", "Google TAG"];
      if (/ransomware/i.test(t+d)) tags.push("ransomware");
      if (/phish/i.test(t+d)) tags.push("phishing");
      return tags;
    }, 6);
  } catch (e) { console.error("Google TAG failed:", e.message); return []; }
}

// ─── BleepingComputer ────────────────────────────────────────────────────────

async function fetchBleepingComputer() {
  try {
    const res  = await fetch("https://www.bleepingcomputer.com/feed/", { headers: { "User-Agent": "ThreatLens/1.0" } });
    const text = await res.text();
    return parseRSS(text, "BLEEPING", guessSeverity, (t, d) => {
      const tags = [];
      if (/ransomware/i.test(t+d)) tags.push("ransomware");
      if (/breach/i.test(t+d))     tags.push("breach");
      if (/vulnerab|CVE/i.test(t+d)) tags.push("vulnerability");
      if (/phish/i.test(t+d))      tags.push("phishing");
      return tags.length ? tags : ["news"];
    }, 8);
  } catch (e) { console.error("BleepingComputer failed:", e.message); return []; }
}

// ─── Cisco Talos ─────────────────────────────────────────────────────────────

async function fetchTalos() {
  try {
    const res  = await fetch("https://blog.talosintelligence.com/rss/", { headers: { "User-Agent": "ThreatLens/1.0" } });
    const text = await res.text();
    return parseRSS(text, "TALOS", guessSeverity, () => ["Cisco", "Talos"], 6);
  } catch (e) { console.error("Talos failed:", e.message); return []; }
}

// ─── Microsoft Security Blog ─────────────────────────────────────────────────

async function fetchMicrosoft() {
  try {
    const res  = await fetch("https://www.microsoft.com/en-us/security/blog/feed/", { headers: { "User-Agent": "ThreatLens/1.0" } });
    const text = await res.text();
    return parseRSS(text, "MSFT", guessSeverity, (t, d) => {
      const tags = ["Microsoft"];
      if (/windows/i.test(t+d))  tags.push("Windows");
      if (/azure/i.test(t+d))    tags.push("Azure");
      if (/defender/i.test(t+d)) tags.push("Defender");
      return tags;
    }, 6);
  } catch (e) { console.error("Microsoft failed:", e.message); return []; }
}

// ─── NCSC Switzerland Security Hub ──────────────────────────────────────────

async function fetchNCSC() {
  try {
    const res  = await fetch(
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
  } catch (e) { console.error("NCSC failed:", e.message); return []; }
}

// ─── Main handler ────────────────────────────────────────────────────────────

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");

  // Rate limiting: 5 requests per minute per IP
  const clientIP = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown';
  if (!checkRateLimit(clientIP)) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ error: 'Too many requests. Please try again in 1 minute.' });
  }

  try {
    const results = await Promise.allSettled([
      fetchCISA(),
      fetchNVD(),
      fetchSANS(),
      fetchMalwareBazaar(),
      fetchURLhaus(),
      fetchGoogleTAG(),
      fetchBleepingComputer(),
      fetchTalos(),
      fetchMicrosoft(),
      fetchNCSC(),
    ]);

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

    res.setHeader("Cache-Control", "s-maxage=21600");
    res.json({ threats, stats, sourcesUsed, generatedAt: new Date().toISOString() });

  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}
