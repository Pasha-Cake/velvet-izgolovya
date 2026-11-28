// Лендинги Вельвет-ПРО (волны 2–4): статика по поддоменам + приём заявок с форм.
// Один процесс обслуживает все поддомены: сайт выбирается по заголовку Host → папка sites/<host>/.
// Заявка: POST /api/lead (JSON) → письмо на адреса из LEAD_RECIPIENTS через SMTP (как у лендинга «Одежда сцены»).
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import nodemailer from 'nodemailer'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const SITES = path.join(ROOT, 'sites')
const PORT = parseInt(process.env.PORT || '3010', 10)
const RECIPIENTS = (process.env.LEAD_RECIPIENTS || 'info@velvet-pro.ru,pirogov@cn.ru,pavelorleansky@gmail.com')
  .split(',').map((s) => s.trim()).filter(Boolean)
const DRY = process.env.MAIL_DRY_RUN === '1' // для проверки без SMTP: письмо пишется в лог
const KNOWN = new Set(fs.readdirSync(SITES).filter((d) => fs.statSync(path.join(SITES, d)).isDirectory()))
const DEFAULT_SITE = process.env.DEFAULT_SITE || '' // для локальной проверки без DNS: ?site=… или DEFAULT_SITE

const transporter = DRY ? null : nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT || '587', 10),
  secure: process.env.SMTP_SECURE === 'true',
  auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined,
  connectionTimeout: 15000, greetingTimeout: 15000, socketTimeout: 30000,
})

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml; charset=utf-8', '.pdf': 'application/pdf', '.json': 'application/json' }

// ---------- защита: экранирование, лимиты (замечание LA-CHATTE по «Одежде сцены»: HTML в форме = фишинг в письме) ----------
const escapeHtml = (v) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;')
const oneLine = (v, max) => String(v ?? '').replace(/[\r\n\t]+/g, ' ').replace(/[<>]/g, '').trim().slice(0, max)
const multiLine = (v, max) => String(v ?? '').replace(/\r/g, '').replace(/[<>]/g, '').trim().slice(0, max)
const hits = new Map() // ip -> [timestamps]
function limited(ip) {
  const now = Date.now(), win = 10 * 60 * 1000, max = 10
  const a = (hits.get(ip) || []).filter((t) => now - t < win); a.push(now); hits.set(ip, a)
  if (hits.size > 5000) hits.clear()
  return a.length > max
}

function readBody(req, limit = 32 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = []
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('too large'), { code: 413 })); req.destroy() } else chunks.push(c) })
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

const FILE_EXT = new Set(['pdf', 'doc', 'docx', 'jpg', 'jpeg', 'png', 'dwg', 'dxf'])
// сигнатуры файлов: подмена расширения (например, .exe → .pdf) отсекается
function sigOk(ext, b) {
  const h = b.subarray(0, 8).toString('hex')
  if (ext === 'pdf') return b.subarray(0, 4).toString() === '%PDF'
  if (ext === 'png') return h.startsWith('89504e47')
  if (ext === 'jpg' || ext === 'jpeg') return h.startsWith('ffd8ff')
  if (ext === 'docx') return h.startsWith('504b0304')
  if (ext === 'doc') return h.startsWith('d0cf11e0')
  if (ext === 'dwg') return b.subarray(0, 2).toString() === 'AC'
  if (ext === 'dxf') return !b.subarray(0, 512).includes(0)
  return false
}

// письмо в табличном виде, как у «Одежды сцены» (просьба Антона 27.11.2026): строки «Поле: значение» → строки таблицы
function toTable(text) {
  const td = 'padding:6px 12px;border:1px solid #e3e3e3;vertical-align:top;font:14px/1.45 Arial,sans-serif'
  const rows = text.split('\n').map((l) => l.trim()).filter((l) => l && l !== '—').map((l) => {
    const m = l.match(/^([^:]{1,60}):\s(.*)$/)
    return m ? `<tr><td style="${td};background:#f6f6f6;font-weight:600;white-space:nowrap">${escapeHtml(m[1])}</td><td style="${td}">${escapeHtml(m[2])}</td></tr>`
      : `<tr><td colspan="2" style="${td}">${escapeHtml(l)}</td></tr>`
  })
  return `<table style="border-collapse:collapse;max-width:720px">${rows.join('')}</table>`
}

function json(res, code, obj) { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)) }

async function handleLead(req, res, host) {
  const ip = (req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim()
  if (limited(ip)) return json(res, 429, { ok: false, error: 'Слишком много заявок, попробуйте позже' })
  let d
  try { d = JSON.parse(await readBody(req, 15 * 1024 * 1024)) } catch (e) { return json(res, e.code === 413 ? 413 : 400, { ok: false, error: 'bad request' }) }
  if (d._gotcha) return json(res, 200, { ok: true }) // honeypot: бот — делаем вид, что всё хорошо
  const name = oneLine(d.name, 100), contact = oneLine(d.contact, 150)
  if (name.length < 2 || contact.length < 3) return json(res, 400, { ok: false, error: 'Укажите имя и контакт' })
  if (d.consent !== true) return json(res, 400, { ok: false, error: 'Нужно согласие на обработку персональных данных' })
  const site = KNOWN.has(host) ? host : 'unknown'
  const subject = oneLine(d.subject, 200) || `Запрос с сайта ${site}: ${name}`
  const text = multiLine(d.body, 6000)
  const html = `<h2 style="font:600 18px Arial,sans-serif">${escapeHtml(subject)}</h2>${toTable(text)}` +
    `<p style="color:#888;font-size:12px">Сайт: ${escapeHtml(site)} · IP: ${escapeHtml(ip)} · ${escapeHtml(new Date().toLocaleString('ru-RU', { timeZone: 'Europe/Moscow' }))} МСК</p>`
  // вложения из формы (чертежи, фото, ТЗ): до 5 файлов, до 10 МБ каждый, только безопасные расширения и сигнатуры
  const attachments = []
  for (const f of (Array.isArray(d.files) ? d.files : []).slice(0, 5)) {
    const fname = oneLine(f && f.name, 120).replace(/[\\/:*?"|]/g, '_')
    const ext = (fname.match(/\.([a-z0-9]{2,4})$/i) || [])[1]?.toLowerCase()
    if (!ext || !FILE_EXT.has(ext) || typeof f.data !== 'string') continue
    const buf = Buffer.from(f.data, 'base64')
    if (!buf.length || buf.length > 10 * 1024 * 1024 || !sigOk(ext, buf)) continue
    attachments.push({ filename: fname, content: buf })
  }
  const msg = { from: process.env.SMTP_FROM || process.env.MAIL_FROM || process.env.SMTP_USER, to: RECIPIENTS.join(', '), subject, text: text + `\n\nСайт: ${site}; IP: ${ip}`, html, attachments }
  try {
    if (DRY) console.log('[MAIL_DRY_RUN]', JSON.stringify({ ...msg, attachments: attachments.map((x) => `${x.filename} (${x.content.length} B)`) }))
    else await transporter.sendMail(msg)
    console.log(new Date().toISOString(), 'lead ok', site, name)
    return json(res, 200, { ok: true })
  } catch (e) {
    console.error(new Date().toISOString(), 'lead mail error', site, e.message)
    return json(res, 502, { ok: false, error: 'Не удалось отправить. Напишите нам в Telegram или на info@velvet-pro.ru' })
  }
}

// /api/health — для ежедневного мониторинга (monitor/check.mjs): жив ли процесс и принимает ли SMTP логин.
// Проверка SMTP кэшируется на 10 минут, наружу отдаётся только ok/error без деталей.
let health = { at: 0, smtp: 'unknown' }
async function handleHealth(res) {
  if (DRY) return json(res, 200, { ok: true, smtp: 'dry-run', sites: KNOWN.size })
  if (Date.now() - health.at > 10 * 60 * 1000) {
    try { await transporter.verify(); health = { at: Date.now(), smtp: 'ok' } }
    catch (e) { console.error(new Date().toISOString(), 'health smtp error', e.message); health = { at: Date.now(), smtp: 'error' } }
  }
  return json(res, health.smtp === 'ok' ? 200 : 503, { ok: health.smtp === 'ok', smtp: health.smtp, sites: KNOWN.size })
}

function serveStatic(req, res, host) {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname)
  if (p.includes('\0')) { res.writeHead(400); return res.end() }
  const base = path.join(SITES, host)
  let f = path.normalize(path.join(base, p))
  if (!f.startsWith(base)) { res.writeHead(403); return res.end() }
  if (fs.existsSync(f) && fs.statSync(f).isDirectory()) {
    if (!p.endsWith('/')) { res.writeHead(301, { Location: p + '/' }); return res.end() }
    f = path.join(f, 'index.html')
  }
  if (!fs.existsSync(f)) {
    const nf = path.join(base, '404.html')
    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' })
    return res.end(fs.existsSync(nf) ? fs.readFileSync(nf) : 'Страница не найдена')
  }
  const ext = path.extname(f).toLowerCase()
  const cache = ext === '.html' ? 'no-cache' : 'public, max-age=2592000'
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': cache, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' })
  fs.createReadStream(f).pipe(res)
}

http.createServer(async (req, res) => {
  try {
    let host = String(req.headers.host || '').toLowerCase().replace(/:\d+$/, '')
    const q = new URL(req.url, 'http://x').searchParams.get('site')
    if (!KNOWN.has(host)) host = (q && KNOWN.has(q)) ? q : DEFAULT_SITE
    if (!KNOWN.has(host)) { res.writeHead(404); return res.end('unknown site') }
    if (req.url === '/api/health') return await handleHealth(res)
    if (req.url.startsWith('/api/lead')) {
      if (req.method !== 'POST') { res.writeHead(405, { Allow: 'POST' }); return res.end() }
      return await handleLead(req, res, host)
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end() }
    serveStatic(req, res, host)
  } catch (e) { console.error(e); res.writeHead(500); res.end() }
}).listen(PORT, () => console.log(`velvet-landings: ${KNOWN.size} сайтов, порт ${PORT}, получатели: ${RECIPIENTS.join(', ')}${DRY ? ' (DRY RUN)' : ''}`))
