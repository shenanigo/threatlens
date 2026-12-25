// ThreatLens — RSS 2.0 feed
import { cacheHeader, checkRateLimit, getThreats } from "./_lib/feeds.js";

const SITE = "https://threatlens-pied.vercel.app/";

// Upstream text may already contain entities: decode once, then escape once
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
const decode = s => s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
  if (e[0] !== "#") return ENTITIES[e.toLowerCase()] ?? m;
  const n = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1));
  return n <= 0x10ffff ? String.fromCodePoint(n) : m;
});

const esc = value => decode(String(value ?? ""))
  .replace(/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, "")
  .replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]);

function item(t) {
  const link = /^https?:\/\//i.test(t.url || "") ? t.url : SITE;
  const date = new Date(t.date);
  return `    <item>
      <title>${esc(t.title)}</title>
      <link>${esc(link)}</link>
      <guid isPermaLink="false">${esc(`${t.source}|${link}|${t.title}`)}</guid>
      <category>${esc(t.severity)}</category>
      <category>${esc(t.source)}</category>${Number.isNaN(date.getTime()) ? "" : `
      <pubDate>${date.toUTCString()}</pubDate>`}
      <description>${esc(t.summary)}</description>
    </item>`;
}

export function buildRSS(threats, generatedAt) {
  const newest = [...threats].sort((a, b) => String(b.date).localeCompare(String(a.date)));
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>ThreatLens</title>
    <link>${SITE}</link>
    <description>Cyber threat intelligence digest</description>
    <lastBuildDate>${new Date(generatedAt).toUTCString()}</lastBuildDate>
${newest.map(item).join("\n")}
  </channel>
</rss>
`;
}

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");

  const clientIP = req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown";
  if (!checkRateLimit(clientIP)) {
    res.setHeader("Retry-After", "60");
    return res.status(429).send("Too many requests. Please try again in 1 minute.");
  }

  try {
    const { threats, feeds, generatedAt } = await getThreats();
    res.setHeader("Content-Type", "application/rss+xml; charset=utf-8");
    res.setHeader("Cache-Control", cacheHeader(feeds));
    res.send(buildRSS(threats, generatedAt));
  } catch (e) {
    console.error("RSS failed:", e.message);
    res.status(500).send("Feed unavailable.");
  }
}
