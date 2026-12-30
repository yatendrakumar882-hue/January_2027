const nodemailer = require("nodemailer");
const crypto = require("crypto");

const EMAIL_REGEX = /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]{2,}$/;
const MAX_BATCH_SIZE = 25;
const TRANSPORTER_CACHE = new Map();
const MAX_CACHE_SIZE = 5;

function sanitizeHeader(value) {
  return String(value || "")
    .replace(/[\r\n\0]+/g, " ")
    .replace(/\s+/g, " ")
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

function formatNameFromEmail(email) {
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

function decodeHtmlEntities(text) {
  return text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

function htmlToPlainText(html) {
  const withLinks = String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<a\s+[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, url, label) => {
      const cleanLabel = label.replace(/<[^>]+>/g, "").trim();
      return cleanLabel && cleanLabel !== url ? `${cleanLabel} (${url})` : url;
    })
    .replace(/<\s*br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|h[1-6]|tr)>/gi, "\n\n")
    .replace(/<li[^>]*>/gi, "- ")
    .replace(/<\/li>/gi, "\n")
    .replace(/<[^>]+>/g, "");

  return decodeHtmlEntities(withLinks)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function wrapHtmlDocument(content) {
  if (/<html[\s>]/i.test(content) || /<body[\s>]/i.test(content)) {
    return content;
  }
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="UTF-8" />',
    '<meta name="viewport" content="width=device-width, initial-scale=1.0" />',
    "</head>",
    '<body style="margin:0;padding:12px 0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:1.6;color:#1e293b;">',
    content,
    "</body>",
    "</html>",
  ].join("");
}

function personalize(template, name, email, forHtml = false) {
  const safeName = forHtml ? escapeHtml(name) : name;
  const safeEmail = forHtml ? escapeHtml(email) : email;
  return String(template || "")
    .replace(/\{\{\s*name\s*\}\}/gi, safeName)
    .replace(/\{\{\s*email\s*\}\}/gi, safeEmail);
}

function getCacheKey(user, pass) {
  return crypto.createHash("sha256").update(`${user}:${pass}`).digest("hex");
}

function createGmailTransporter(user, pass, useFallbackPort = false) {
  return nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: useFallbackPort ? 587 : 465,
    secure: !useFallbackPort,
    requireTLS: useFallbackPort,
    pool: true,
    maxConnections: 2,
    maxMessages: 100,
    connectionTimeout: 12000,
    greetingTimeout: 12000,
    socketTimeout: 25000,
    tls: {
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
    },
    auth: { user, pass },
  });
}

function getCachedTransporter(user, pass) {
  const key = getCacheKey(user, pass);
  if (TRANSPORTER_CACHE.has(key)) {
    return TRANSPORTER_CACHE.get(key);
  }
  if (TRANSPORTER_CACHE.size >= MAX_CACHE_SIZE) {
    const oldestKey = TRANSPORTER_CACHE.keys().next().value;
    const oldTx = TRANSPORTER_CACHE.get(oldestKey);
    TRANSPORTER_CACHE.delete(oldestKey);
    try { oldTx.close(); } catch {}
  }
  const tx = createGmailTransporter(user, pass, false);
  TRANSPORTER_CACHE.set(key, tx);
  return tx;
}

function dropCachedTransporter(user, pass) {
  const key = getCacheKey(user, pass);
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
      error: "Gmail login failed. Check Gmail address, 2-Step Verification, and 16-digit App Password.",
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
    return {
      error: msg,
      code,
      authError: false,
      rateLimit: false,
      retryable: true,
    };
  }

  if ([550, 551, 552, 553, 554].includes(responseCode)) {
    return {
      error: lower.includes("does not exist") || lower.includes("user unknown")
        ? "Recipient email address does not exist."
        : msg,
      code,
      authError: false,
      rateLimit: false,
      retryable: false,
    };
  }

  return {
    error: msg,
    code,
    authError: false,
    rateLimit: false,
    retryable: false,
  };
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
    const email = sanitizeHeader(typeof entry === "string" ? entry : entry?.email).toLowerCase();
    const customName = sanitizeHeader(typeof entry === "object" && entry ? entry.name : "");
    if (!email || !EMAIL_REGEX.test(email) || seen.has(email)) continue;
    seen.add(email);
    list.push({
      email,
      name: customName || formatNameFromEmail(email),
    });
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

  const cleanGmail = sanitizeHeader(gmailId).toLowerCase();
  const cleanPass = String(appPassword || "").replace(/\s+/g, "");
  const cleanSenderName = sanitizeHeader(senderName).replace(/[<>"]/g, "").slice(0, 78);
  const cleanSubjectTemplate = sanitizeHeader(subject);
  const rawMessage = String(message || "").trim();
  const recipients = normalizeRecipients(body);

  if (!cleanGmail || !EMAIL_REGEX.test(cleanGmail)) {
    return res.status(400).json({ error: "Invalid sender Gmail address" });
  }
  if (!cleanPass || cleanPass.length < 8) {
    return res.status(400).json({ error: "Valid Gmail App Password is required" });
  }
  if (!cleanSubjectTemplate || !rawMessage) {
    return res.status(400).json({ error: "Subject and message body are required" });
  }
  if (recipients.length === 0) {
    return res.status(400).json({ error: "At least one valid recipient email is required" });
  }

  const fromField = cleanSenderName
    ? { name: cleanSenderName, address: cleanGmail }
    : cleanGmail;
  const senderDomain = cleanGmail.split("@")[1] || "gmail.com";
  const safeDelayMs = Math.min(Math.max(Number(delayMs) || 0, 0), 3000);

  let transporter = getCachedTransporter(cleanGmail, cleanPass);
  const results = [];
  let sent = 0;
  let failed = 0;
  let authError = false;
  let rateLimit = false;

  const buildMailOptions = (item) => {
    const finalSubject = sanitizeHeader(personalize(cleanSubjectTemplate, item.name, item.email, false));
    const uniqueId = `<${crypto.randomBytes(12).toString("hex")}.${Date.now()}@${senderDomain}>`;

    const mail = {
      from: fromField,
      to: item.email,
      replyTo: fromField,
      subject: finalSubject,
      messageId: uniqueId,
      date: new Date(),
      textEncoding: "quoted-printable",
    };

    if (isHtml) {
      const personalizedHtml = personalize(rawMessage, item.name, item.email, true);
      mail.html = wrapHtmlDocument(personalizedHtml);
      mail.text = htmlToPlainText(personalizedHtml) || personalizedHtml.replace(/<[^>]+>/g, " ").trim();
    } else {
      mail.text = personalize(rawMessage, item.name, item.email, false);
    }

    return mail;
  };

  const sendWithRetry = async (item) => {
    const mailOptions = buildMailOptions(item);

    try {
      const info = await transporter.sendMail(mailOptions);
      return { email: item.email, success: true, id: info.messageId, retried: false };
    } catch (firstErr) {
      const firstInfo = classifyError(firstErr);

      if (firstInfo.authError || firstInfo.rateLimit || !firstInfo.retryable) {
        if (firstInfo.authError) dropCachedTransporter(cleanGmail, cleanPass);
        return { email: item.email, success: false, ...firstInfo };
      }

      // Drop stale socket and retry once using STARTTLS fallback on port 587 if connection failed
      dropCachedTransporter(cleanGmail, cleanPass);
      const usePort587 = ["ECONNECTION", "ETIMEDOUT", "ESOCKET", "ECONNRESET"].includes(firstInfo.code);
      await wait(700);

      let fallbackTx = null;
      try {
        if (usePort587) {
          fallbackTx = createGmailTransporter(cleanGmail, cleanPass, true);
          const info = await fallbackTx.sendMail(mailOptions);
          try { fallbackTx.close(); } catch {}
          return { email: item.email, success: true, id: info.messageId, retried: true };
        } else {
          transporter = getCachedTransporter(cleanGmail, cleanPass);
          const info = await transporter.sendMail(mailOptions);
          return { email: item.email, success: true, id: info.messageId, retried: true };
        }
      } catch (retryErr) {
        if (fallbackTx) {
          try { fallbackTx.close(); } catch {}
        }
        const retryInfo = classifyError(retryErr);
        if (retryInfo.authError) dropCachedTransporter(cleanGmail, cleanPass);
        return { email: item.email, success: false, ...retryInfo, retried: true };
      }
    }
  };

  for (let i = 0; i < recipients.length; i++) {
    const result = await sendWithRetry(recipients[i]);
    results.push(result);

    if (result.success) {
      sent++;
    } else {
      failed++;
      if (result.authError) {
        authError = true;
        break;
      }
      if (result.rateLimit) {
        rateLimit = true;
        break;
      }
    }

    if (i < recipients.length - 1 && safeDelayMs > 0) {
      await wait(safeDelayMs);
    }
  }

  // Backward-compatible single-recipient response
  if (!isBatchMode) {
    const single = results[0];
    if (single.success) {
      return res.status(200).json({ success: true, id: single.id, retried: single.retried, results });
    }
    const status = single.authError ? 401 : single.rateLimit ? 429 : 500;
    return res.status(status).json({
      success: false,
      error: single.error,
      code: single.code,
      authError: single.authError,
      rateLimit: single.rateLimit,
      results,
    });
  }

  const httpStatus = authError && sent === 0 ? 401 : rateLimit && sent === 0 ? 429 : 200;
  return res.status(httpStatus).json({
    success: failed === 0,
    sent,
    failed,
    authError,
    rateLimit,
    results,
  });
};
