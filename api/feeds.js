// ThreatLens — JSON API
import { cacheHeader, checkRateLimit, getThreats } from "./_lib/feeds.js";

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");

  // Rate limiting: 5 requests per minute per IP
  const clientIP = req.headers['x-forwarded-for'] || req.connection.remoteAddress || 'unknown';
  if (!checkRateLimit(clientIP)) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ error: 'Too many requests. Please try again in 1 minute.' });
  }

  try {
    const data = await getThreats();
    res.setHeader("Cache-Control", cacheHeader(data.feeds));
    res.json(data);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
}
