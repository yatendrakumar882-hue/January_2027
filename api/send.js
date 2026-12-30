const nodemailer = require("nodemailer");
const crypto = require("crypto");

const EMAIL_REGEX = /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]{2,}$/;
const MAX_BATCH_SIZE = 25;
const TRANSPORTER_CACHE = new Map();
const MAX_CACHE_SIZE = 5;

function cleanLine(value) {
  return String(value || "")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/[\r\n\0]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function cleanBody(value) {
  return String(value || "")
    .replace(/\r\n/g, "\n")
    .replace(/[\u200B-\u200D\uFEFF]/g, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function nameFromEmail(email) {
  const local = String(email || "").split("@")[0] || "there";
  const cleaned = local
    .replace(/[._-]+/g, " ")
    .replace(/\d+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!cleaned) return "there";
  return cleaned
    .split(" ")
    .map(w => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join(" ");
}

function htmlToText(html) {
  return String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, url, label) => {
      const text = label.replace(/<[^>]+>/g, "").trim();
      return text && text !== url ? `${text} (${url})` : url;
    })
    .replace(/<\s*br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|h[1-6]|tr)>/gi, "\n\n")
    .replace(/<li[^>]*>/gi, "- ")
    .replace(/<\/li>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

// Natural message variation for {Hi|Hello|Hey} without touching {{name}} / {{email}} or CSS
function applySpintax(text) {
  return String(text || "").replace(/\{([^{}|;]+(?:\|[^{}|;]+)+)\}/g, (_, group) => {
    const options = group.split("|").map(s => s.trim()).filter(Boolean);
    if (options.length === 0) return "";
    return options[Math.floor(Math.random() * options.length)];
  });
}

function personalize(template, name, email, forHtml = false) {
  const safeName = forHtml ? escapeHtml(name) : name;
  const safeEmail = forHtml ? escapeHtml(email) : email;
  return String(template || "")
    .replace(/\{\{\s*name\s*\}\}/gi, safeName)
    .replace(/\{\{\s*email\s*\}\}/gi, safeEmail);
}

function renderTemplate(template, name, email, forHtml = false) {
  return personalize(applySpintax(template), name, email, forHtml);
}

function cacheKey(user, pass) {
  return crypto.createHash("sha256").update(`${user}:${pass}`).digest("hex");
}

function createTransporter(user, pass, usePort587 = false) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: usePort587 ? 587 : 465,
    secure: !usePort587,
    requireTLS: usePort587,
    pool: true,
    maxConnections: 5,
    maxMessages: 100,
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 20000,
    auth: { user, pass },
  });
}

function getTransporter(user, pass) {
  const key = cacheKey(user, pass);
  if (TRANSPORTER_CACHE.has(key)) {
    return TRANSPORTER_CACHE.get(key);
  }
  if (TRANSPORTER_CACHE.size >= MAX_CACHE_SIZE) {
    const oldestKey = TRANSPORTER_CACHE.keys().next().value;
    const oldTx = TRANSPORTER_CACHE.get(oldestKey);
    TRANSPORTER_CACHE.delete(oldestKey);
    try { oldTx.close(); } catch {}
  }
  const tx = createTransporter(user, pass, false);
  TRANSPORTER_CACHE.set(key, tx);
  return tx;
}

function dropTransporter(user, pass) {
  const key = cacheKey(user, pass);
  const tx = TRANSPORTER_CACHE.get(key);
  if (tx) {
    TRANSPORTER_CACHE.delete(key);
    try { tx.close(); } catch {}
  }
}

function classifyError(err) {
  const msg = String(err?.message || "SMTP send failed");
  const code = err?.code || null;
  const responseCode = Number(err?.responseCode || 0);
  const lower = msg.toLowerCase();

  if (
    code === "EAUTH" ||
    responseCode === 534 ||
    responseCode === 535 ||
    lower.includes("invalid login") ||
    lower.includes("username and password not accepted") ||
    lower.includes("application-specific password")
  ) {
    return {
      error: "Gmail login failed. Check Gmail, 2-Step Verification, and 16-digit App Password.",
      code: code || "EAUTH",
      authError: true,
      rateLimit: false,
      retryable: false,
    };
  }

  if (
    lower.includes("daily user sending limit") ||
    lower.includes("sending limit exceeded") ||
    lower.includes("quota exceeded") ||
    (responseCode === 550 && lower.includes("5.4.5"))
  ) {
    return {
      error: "Gmail daily sending limit reached.",
      code: code || "RATE_LIMIT",
      authError: false,
      rateLimit: true,
      retryable: false,
    };
  }

  if (
    [421, 450, 451, 452].includes(responseCode) ||
    ["ECONNECTION", "ETIMEDOUT", "ESOCKET", "ECONNRESET", "EPIPE", "EDNS"].includes(code) ||
    lower.includes("temporary") ||
    lower.includes("timeout") ||
    lower.includes("try again later")
  ) {
    return { error: msg, code, authError: false, rateLimit: false, retryable: true };
  }

  if ([550, 551, 552, 553, 554].includes(responseCode)) {
    return {
      error: lower.includes("does not exist") || lower.includes("user unknown")
        ? "Recipient email does not exist."
        : msg,
      code,
      authError: false,
      rateLimit: false,
      retryable: false,
    };
  }

  return { error: msg, code, authError: false, rateLimit: false, retryable: false };
}

function normalizeRecipients(body) {
  const rawList = Array.isArray(body.recipients)
    ? body.recipients
    : body.recipient
      ? [body.recipient]
      : [];

  const seen = new Set();
  const list = [];

  for (const entry of rawList) {
    const email = cleanLine(typeof entry === "string" ? entry : entry?.email).toLowerCase();
    const customName = cleanLine(typeof entry === "object" && entry ? entry.name : "");
    if (!email || !EMAIL_REGEX.test(email) || seen.has(email)) continue;
    seen.add(email);
    list.push({ email, name: customName || nameFromEmail(email) });
    if (list.length >= MAX_BATCH_SIZE) break;
  }

  return list;
}

const wait = (ms) => new Promise(resolve => setTimeout(resolve, ms));

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "OPTIONS") {
    return res.status(204).end();
  }
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      return res.status(400).json({ error: "Invalid JSON body" });
    }
  }
  body = body || {};

  const isBatchMode = Array.isArray(body.recipients);
  const { senderName, gmailId, appPassword, subject, message, isHtml, delayMs } = body;

  const cleanGmail = cleanLine(gmailId).toLowerCase();
  const cleanPass = String(appPassword || "").replace(/\s+/g, "");
  const cleanSender = cleanLine(senderName).replace(/[<>"]/g, "").slice(0, 78);
  const cleanSubject = cleanLine(subject);
  const rawMessage = cleanBody(message);
  const recipients = normalizeRecipients(body);

  if (!cleanGmail || !EMAIL_REGEX.test(cleanGmail)) {
    return res.status(400).json({ error: "Invalid sender Gmail address" });
  }
  if (!cleanPass || cleanPass.length < 8) {
    return res.status(400).json({ error: "Valid Gmail App Password is required" });
  }
  if (!cleanSubject || !rawMessage) {
    return res.status(400).json({ error: "Subject and message body are required" });
  }
  if (recipients.length === 0) {
    return res.status(400).json({ error: "At least one valid recipient email is required" });
  }

  const fromField = cleanSender ? { name: cleanSender, address: cleanGmail } : cleanGmail;
  const safeDelayMs = Math.min(Math.max(Number(delayMs) || 0, 0), 3000);
  const transporter = getTransporter(cleanGmail, cleanPass);

  const buildMail = (item) => {
    const mail = {
      from: fromField,
      to: item.email,
      subject: cleanLine(renderTemplate(cleanSubject, item.name, item.email, false)),
    };

    if (isHtml) {
      const html = renderTemplate(rawMessage, item.name, item.email, true);
      mail.html = html;
      mail.text = htmlToText(html) || html.replace(/<[^>]+>/g, " ").trim();
    } else {
      mail.text = renderTemplate(rawMessage, item.name, item.email, false);
    }

    return mail;
  };

  const sendOne = async (item) => {
    const mail = buildMail(item);
    try {
      const info = await transporter.sendMail(mail);
      return { email: item.email, success: true, id: info.messageId, retried: false };
    } catch (firstErr) {
      const firstInfo = classifyError(firstErr);
      if (firstInfo.authError || firstInfo.rateLimit || !firstInfo.retryable) {
        if (firstInfo.authError) dropTransporter(cleanGmail, cleanPass);
        return { email: item.email, success: false, ...firstInfo };
      }

      await wait(450);
      let fallbackTx = null;
      try {
        const use587 = ["ECONNECTION", "ETIMEDOUT", "ESOCKET", "ECONNRESET"].includes(firstInfo.code);
        fallbackTx = createTransporter(cleanGmail, cleanPass, use587);
        const info = await fallbackTx.sendMail(mail);
        try { fallbackTx.close(); } catch {}
        return { email: item.email, success: true, id: info.messageId, retried: true };
      } catch (retryErr) {
        if (fallbackTx) {
          try { fallbackTx.close(); } catch {}
        }
        const retryInfo = classifyError(retryErr);
        if (retryInfo.authError) dropTransporter(cleanGmail, cleanPass);
        return { email: item.email, success: false, ...retryInfo, retried: true };
      }
    }
  };

  const results = new Array(recipients.length);
  let nextIndex = 0;
  let sent = 0;
  let failed = 0;
  let authError = false;
  let rateLimit = false;

  // Balanced pooled concurrency matched to requested delay (fast yet smooth for Gmail)
  const maxWorkers = safeDelayMs <= 200 ? 3 : safeDelayMs <= 500 ? 2 : 1;
  const concurrency = Math.min(maxWorkers, recipients.length);

  const worker = async (workerId) => {
    if (workerId > 0) await wait(workerId * Math.max(80, Math.min(safeDelayMs, 250)));
    while (nextIndex < recipients.length && !authError && !rateLimit) {
      const idx = nextIndex++;
      const resItem = await sendOne(recipients[idx]);
      results[idx] = resItem;

      if (resItem.success) {
        sent++;
      } else {
        failed++;
        if (resItem.authError) authError = true;
        if (resItem.rateLimit) rateLimit = true;
      }

      if (safeDelayMs > 0 && nextIndex < recipients.length && !authError && !rateLimit) {
        await wait(safeDelayMs);
      }
    }
  };

  await Promise.all(Array.from({ length: concurrency }, (_, i) => worker(i)));
  const finalResults = results.filter(Boolean);

  if (!isBatchMode) {
    const single = finalResults[0];
    if (single.success) {
      return res.status(200).json({ success: true, id: single.id, retried: single.retried, results: finalResults });
    }
    const status = single.authError ? 401 : single.rateLimit ? 429 : 500;
    return res.status(status).json({
      success: false,
      error: single.error,
      code: single.code,
      authError: single.authError,
      rateLimit: single.rateLimit,
      results: finalResults,
    });
  }

  const httpStatus = authError && sent === 0 ? 401 : rateLimit && sent === 0 ? 429 : 200;
  return res.status(httpStatus).json({
    success: failed === 0,
    sent,
    failed,
    authError,
    rateLimit,
    results: finalResults,
  });
};
