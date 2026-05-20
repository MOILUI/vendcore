#!/usr/bin/env node
/**
 * VendCore — Backend SaaS pour distributeurs automatiques
 * Auth JWT · Stripe Connect · SQLite · WebSocket temps réel
 */

require('dotenv').config();
const express      = require('express');
const path         = require('path');
const crypto       = require('crypto');
const { v4: uuidv4 } = require('uuid');
const bcrypt       = require('bcryptjs');
const jwt          = require('jsonwebtoken');
const Database     = require('better-sqlite3');
const Stripe       = require('stripe');
const { WebSocketServer } = require('ws');
const http         = require('http');

// ─── Config ───────────────────────────────────────────────────────────────────
const PORT         = parseInt(process.env.PORT || '3000');
const JWT_SECRET   = process.env.JWT_SECRET || 'vendcore_dev_secret_change_in_prod';
const STRIPE_KEY   = process.env.STRIPE_SECRET_KEY || '';
const STRIPE_WSEC  = process.env.STRIPE_WEBHOOK_SECRET || '';
const APP_URL      = process.env.APP_URL || `http://localhost:${PORT}`;
const DB_PATH      = process.env.DB_PATH || 'vendcore.db';

const stripe = STRIPE_KEY ? new Stripe(STRIPE_KEY, { apiVersion: '2024-04-10' }) : null;

// ─── Base de données ───────────────────────────────────────────────────────────
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    email           TEXT UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    name            TEXT NOT NULL,
    company         TEXT,
    phone           TEXT,
    stripe_account_id       TEXT,
    stripe_onboarding_done  INTEGER DEFAULT 0,
    subscription_plan       TEXT DEFAULT 'essential',
    subscription_status     TEXT DEFAULT 'trial',
    trial_ends_at   INTEGER,
    created_at      INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS machines (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL,
    name            TEXT NOT NULL,
    location        TEXT,
    pairing_code    TEXT UNIQUE NOT NULL,
    status          TEXT DEFAULT 'offline',
    firmware_version TEXT,
    last_seen       INTEGER,
    created_at      INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS sales (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT NOT NULL,
    product_name    TEXT NOT NULL,
    quantity        INTEGER DEFAULT 1,
    amount          REAL NOT NULL,
    payment_id      TEXT,
    payment_method  TEXT DEFAULT 'card',
    created_at      INTEGER NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machines(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT NOT NULL,
    type            TEXT NOT NULL,
    message         TEXT NOT NULL,
    status          TEXT DEFAULT 'new',
    created_at      INTEGER NOT NULL,
    resolved_at     INTEGER,
    FOREIGN KEY(machine_id) REFERENCES machines(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS prices (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT NOT NULL,
    product_name    TEXT NOT NULL,
    price           REAL NOT NULL,
    updated_at      INTEGER NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machines(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS telemetry (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT NOT NULL,
    cpu_temp        REAL,
    free_heap       INTEGER,
    wifi_rssi       INTEGER,
    uptime_s        INTEGER,
    vend_count      INTEGER DEFAULT 0,
    created_at      INTEGER NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machines(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS payment_links (
    id              TEXT PRIMARY KEY,
    machine_id      TEXT NOT NULL,
    stripe_link_id  TEXT,
    url             TEXT NOT NULL,
    amount          REAL NOT NULL,
    product_name    TEXT NOT NULL,
    active          INTEGER DEFAULT 1,
    created_at      INTEGER NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machines(id) ON DELETE CASCADE
  );
`);

// ─── Helpers ──────────────────────────────────────────────────────────────────
const now = () => Math.floor(Date.now() / 1000);

function genPairingCode() {
  return crypto.randomBytes(4).toString('hex').toUpperCase();
}

function authMiddleware(req, res, next) {
  const header = req.headers['authorization'] || '';
  const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Token manquant' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Token invalide ou expiré' });
  }
}

function machineOf(userId, machineId) {
  return db.prepare('SELECT * FROM machines WHERE id=? AND user_id=?').get(machineId, userId);
}

// ─── Express ──────────────────────────────────────────────────────────────────
const app    = express();
const server = http.createServer(app);

// Stripe webhook needs raw body
app.use('/api/stripe/webhook', express.raw({ type: 'application/json' }));
app.use(express.json({ limit: '2mb' }));
app.use(require('cors')());
app.use(express.static(path.join(__dirname, 'static')));

// ─── WebSocket (temps réel pour dashboard) ────────────────────────────────────
const wss = new WebSocketServer({ server, path: '/ws' });
const clients = new Map(); // userId → Set<ws>

function pushToUser(userId, event, data) {
  const set = clients.get(userId);
  if (!set) return;
  const msg = JSON.stringify({ event, data, ts: now() });
  set.forEach(ws => { if (ws.readyState === 1) ws.send(msg); });
}

wss.on('connection', (ws, req) => {
  const params = new URLSearchParams(req.url.split('?')[1] || '');
  const token  = params.get('token');
  let userId   = null;
  try {
    userId = jwt.verify(token, JWT_SECRET).id;
  } catch { ws.close(4001, 'unauthorized'); return; }

  if (!clients.has(userId)) clients.set(userId, new Set());
  clients.get(userId).add(ws);
  ws.on('close', () => { clients.get(userId)?.delete(ws); });
  ws.send(JSON.stringify({ event: 'connected', ts: now() }));
});

// ─── AUTH ──────────────────────────────────────────────────────────────────────
app.post('/api/auth/register', async (req, res) => {
  const { email, password, name, company, phone } = req.body;
  if (!email || !password || !name) return res.status(400).json({ error: 'Champs obligatoires: email, password, name' });
  const exists = db.prepare('SELECT id FROM users WHERE email=?').get(email);
  if (exists) return res.status(409).json({ error: 'Email déjà utilisé' });

  const id   = uuidv4();
  const hash = await bcrypt.hash(password, 10);
  const trial = now() + 14 * 86400;
  db.prepare(`INSERT INTO users (id,email,password_hash,name,company,phone,trial_ends_at,created_at)
              VALUES (?,?,?,?,?,?,?,?)`).run(id, email, hash, name, company||null, phone||null, trial, now());

  const token = jwt.sign({ id, email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id, email, name, company } });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user) return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
  const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: { id: user.id, email: user.email, name: user.name, company: user.company } });
});

// ─── USER ──────────────────────────────────────────────────────────────────────
app.get('/api/user/profile', authMiddleware, (req, res) => {
  const user = db.prepare('SELECT id,email,name,company,phone,stripe_onboarding_done,subscription_plan,subscription_status,trial_ends_at,created_at FROM users WHERE id=?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable' });
  res.json(user);
});

app.put('/api/user/profile', authMiddleware, (req, res) => {
  const { name, company, phone } = req.body;
  db.prepare('UPDATE users SET name=?,company=?,phone=? WHERE id=?').run(name, company, phone, req.user.id);
  res.json({ success: true });
});

// ─── MACHINES ─────────────────────────────────────────────────────────────────
app.get('/api/machines', authMiddleware, (req, res) => {
  const machines = db.prepare(`
    SELECT m.*,
      (SELECT COUNT(*) FROM sales s WHERE s.machine_id=m.id AND s.created_at > ?) as sales_today,
      (SELECT COALESCE(SUM(s.amount),0) FROM sales s WHERE s.machine_id=m.id AND s.created_at > ?) as revenue_today,
      (SELECT COUNT(*) FROM alerts a WHERE a.machine_id=m.id AND a.status='new') as active_alerts
    FROM machines m WHERE m.user_id=?
    ORDER BY m.created_at DESC
  `).all(now() - 86400, now() - 86400, req.user.id);
  res.json(machines);
});

app.post('/api/machines', authMiddleware, (req, res) => {
  const { name, location } = req.body;
  if (!name) return res.status(400).json({ error: 'Le nom est obligatoire' });
  const id   = uuidv4();
  const code = genPairingCode();
  db.prepare(`INSERT INTO machines (id,user_id,name,location,pairing_code,created_at) VALUES (?,?,?,?,?,?)`)
    .run(id, req.user.id, name, location || null, code, now());
  res.json({ id, name, location, pairing_code: code, status: 'offline' });
});

app.get('/api/machines/:id', authMiddleware, (req, res) => {
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  res.json(machine);
});

app.put('/api/machines/:id', authMiddleware, (req, res) => {
  const { name, location } = req.body;
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  db.prepare('UPDATE machines SET name=?,location=? WHERE id=?').run(name || machine.name, location || machine.location, req.params.id);
  res.json({ success: true });
});

app.delete('/api/machines/:id', authMiddleware, (req, res) => {
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  db.prepare('DELETE FROM machines WHERE id=?').run(req.params.id);
  res.json({ success: true });
});

app.get('/api/machines/:id/stats', authMiddleware, (req, res) => {
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  const since = req.query.since ? parseInt(req.query.since) : now() - 30 * 86400;

  const salesByDay = db.prepare(`
    SELECT strftime('%Y-%m-%d', datetime(created_at,'unixepoch')) as day,
           COUNT(*) as count, SUM(amount) as revenue
    FROM sales WHERE machine_id=? AND created_at>?
    GROUP BY day ORDER BY day
  `).all(req.params.id, since);

  const topProducts = db.prepare(`
    SELECT product_name, SUM(quantity) as total_qty, SUM(amount) as total_revenue
    FROM sales WHERE machine_id=? AND created_at>?
    GROUP BY product_name ORDER BY total_qty DESC LIMIT 10
  `).all(req.params.id, since);

  const totals = db.prepare(`
    SELECT COUNT(*) as sales_count, COALESCE(SUM(amount),0) as total_revenue
    FROM sales WHERE machine_id=? AND created_at>?
  `).get(req.params.id, since);

  const recentAlerts = db.prepare(`
    SELECT * FROM alerts WHERE machine_id=? ORDER BY created_at DESC LIMIT 20
  `).all(req.params.id);

  res.json({ machine, salesByDay, topProducts, totals, recentAlerts });
});

// ─── SALES ────────────────────────────────────────────────────────────────────
app.get('/api/sales', authMiddleware, (req, res) => {
  const since  = req.query.since ? parseInt(req.query.since) : now() - 30 * 86400;
  const mid    = req.query.machine_id;
  let query    = `SELECT s.*, m.name as machine_name FROM sales s
                  JOIN machines m ON m.id=s.machine_id
                  WHERE m.user_id=? AND s.created_at>?`;
  const params = [req.user.id, since];
  if (mid) { query += ' AND s.machine_id=?'; params.push(mid); }
  query += ' ORDER BY s.created_at DESC LIMIT 500';
  res.json(db.prepare(query).all(...params));
});

app.get('/api/sales/stats', authMiddleware, (req, res) => {
  const since = req.query.since ? parseInt(req.query.since) : now() - 30 * 86400;
  const stats = db.prepare(`
    SELECT strftime('%Y-%m-%d', datetime(s.created_at,'unixepoch')) as day,
           COUNT(*) as count, SUM(s.amount) as revenue
    FROM sales s JOIN machines m ON m.id=s.machine_id
    WHERE m.user_id=? AND s.created_at>?
    GROUP BY day ORDER BY day
  `).all(req.user.id, since);

  const overview = db.prepare(`
    SELECT COUNT(*) as total_sales, COALESCE(SUM(s.amount),0) as total_revenue,
           COUNT(DISTINCT s.machine_id) as machines_active
    FROM sales s JOIN machines m ON m.id=s.machine_id
    WHERE m.user_id=? AND s.created_at>?
  `).get(req.user.id, since);

  res.json({ daily: stats, overview });
});

// ─── ALERTES ──────────────────────────────────────────────────────────────────
app.get('/api/alerts', authMiddleware, (req, res) => {
  const alerts = db.prepare(`
    SELECT a.*, m.name as machine_name FROM alerts a
    JOIN machines m ON m.id=a.machine_id
    WHERE m.user_id=?
    ORDER BY a.created_at DESC LIMIT 200
  `).all(req.user.id);
  res.json(alerts);
});

app.put('/api/alerts/:id', authMiddleware, (req, res) => {
  const { status } = req.body;
  const alert = db.prepare(`
    SELECT a.* FROM alerts a JOIN machines m ON m.id=a.machine_id
    WHERE a.id=? AND m.user_id=?
  `).get(req.params.id, req.user.id);
  if (!alert) return res.status(404).json({ error: 'Alerte introuvable' });
  db.prepare('UPDATE alerts SET status=?,resolved_at=? WHERE id=?')
    .run(status, status === 'resolved' ? now() : null, req.params.id);
  res.json({ success: true });
});

// ─── PRIX ─────────────────────────────────────────────────────────────────────
app.get('/api/machines/:id/prices', authMiddleware, (req, res) => {
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  res.json(db.prepare('SELECT * FROM prices WHERE machine_id=? ORDER BY product_name').all(req.params.id));
});

app.put('/api/machines/:id/prices', authMiddleware, (req, res) => {
  const machine = machineOf(req.user.id, req.params.id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });
  const prices = req.body.prices; // [{product_name, price}]
  if (!Array.isArray(prices)) return res.status(400).json({ error: 'Format invalide' });

  const upsert = db.prepare(`
    INSERT INTO prices (id,machine_id,product_name,price,updated_at) VALUES (?,?,?,?,?)
    ON CONFLICT(machine_id, product_name) DO UPDATE SET price=excluded.price, updated_at=excluded.updated_at
  `);
  // add unique constraint if not exists
  try {
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_prices_machine_product ON prices(machine_id, product_name)');
  } catch {}

  const txn = db.transaction((ps) => {
    ps.forEach(p => upsert.run(uuidv4(), req.params.id, p.product_name, p.price, now()));
  });
  txn(prices);
  pushToUser(req.user.id, 'prices_updated', { machine_id: req.params.id });
  res.json({ success: true });
});

// ─── TÉLÉMÉTRIE BOÎTIER (endpoint public avec pairing code) ──────────────────
app.post('/api/device/data', (req, res) => {
  const { pairing_code, cpu_temp, free_heap, wifi_rssi, uptime_s, vend_count, sales, alerts: devAlerts } = req.body;
  if (!pairing_code) return res.status(400).json({ error: 'pairing_code requis' });

  const machine = db.prepare('SELECT * FROM machines WHERE pairing_code=?').get(pairing_code);
  if (!machine) return res.status(404).json({ error: 'Machine non appairée' });

  // Mettre à jour le statut
  db.prepare('UPDATE machines SET status=?,last_seen=?,firmware_version=? WHERE id=?')
    .run('online', now(), req.body.firmware_version || machine.firmware_version, machine.id);

  // Enregistrer télémétrie
  db.prepare(`INSERT INTO telemetry (id,machine_id,cpu_temp,free_heap,wifi_rssi,uptime_s,vend_count,created_at)
              VALUES (?,?,?,?,?,?,?,?)`)
    .run(uuidv4(), machine.id, cpu_temp||null, free_heap||null, wifi_rssi||null, uptime_s||null, vend_count||0, now());

  // Enregistrer les ventes si présentes
  if (Array.isArray(sales)) {
    const insertSale = db.prepare(`INSERT OR IGNORE INTO sales (id,machine_id,product_name,quantity,amount,payment_method,created_at) VALUES (?,?,?,?,?,?,?)`);
    sales.forEach(s => insertSale.run(s.id || uuidv4(), machine.id, s.product_name, s.quantity||1, s.amount, s.payment_method||'card', s.created_at||now()));
  }

  // Enregistrer les alertes si présentes
  if (Array.isArray(devAlerts)) {
    const insertAlert = db.prepare(`INSERT OR IGNORE INTO alerts (id,machine_id,type,message,created_at) VALUES (?,?,?,?,?)`);
    devAlerts.forEach(a => insertAlert.run(a.id || uuidv4(), machine.id, a.type, a.message, a.created_at||now()));
  }

  // Push WebSocket au propriétaire
  pushToUser(machine.user_id, 'machine_data', { machine_id: machine.id, status: 'online', ts: now() });

  res.json({ success: true, machine_id: machine.id });
});

// Heartbeat boîtier (juste online/offline)
app.post('/api/device/heartbeat', (req, res) => {
  const { pairing_code } = req.body;
  const machine = db.prepare('SELECT * FROM machines WHERE pairing_code=?').get(pairing_code);
  if (!machine) return res.status(404).json({ error: 'Machine non trouvée' });
  db.prepare('UPDATE machines SET status=?,last_seen=? WHERE id=?').run('online', now(), machine.id);
  pushToUser(machine.user_id, 'machine_online', { machine_id: machine.id });
  res.json({ ok: true });
});

// ─── STRIPE CONNECT ───────────────────────────────────────────────────────────
app.post('/api/stripe/connect', authMiddleware, async (req, res) => {
  if (!stripe) return res.status(503).json({ error: 'Stripe non configuré sur ce serveur' });

  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  let accountId = user.stripe_account_id;

  if (!accountId) {
    const account = await stripe.accounts.create({
      type: 'express',
      country: 'FR',
      email: user.email,
      capabilities: { card_payments: { requested: true }, transfers: { requested: true } }
    });
    accountId = account.id;
    db.prepare('UPDATE users SET stripe_account_id=? WHERE id=?').run(accountId, user.id);
  }

  const link = await stripe.accountLinks.create({
    account: accountId,
    refresh_url: `${APP_URL}/app.html#settings`,
    return_url:  `${APP_URL}/app.html#settings?stripe=success`,
    type: 'account_onboarding'
  });

  res.json({ onboarding_url: link.url });
});

app.get('/api/stripe/status', authMiddleware, async (req, res) => {
  const user = db.prepare('SELECT stripe_account_id,stripe_onboarding_done FROM users WHERE id=?').get(req.user.id);
  if (!user.stripe_account_id) return res.json({ connected: false });
  if (user.stripe_onboarding_done) return res.json({ connected: true });

  if (stripe) {
    try {
      const acct = await stripe.accounts.retrieve(user.stripe_account_id);
      const done = acct.details_submitted;
      if (done) db.prepare('UPDATE users SET stripe_onboarding_done=1 WHERE id=?').run(req.user.id);
      return res.json({ connected: done, account_id: user.stripe_account_id });
    } catch (e) {
      return res.json({ connected: false, error: e.message });
    }
  }
  res.json({ connected: false });
});

app.post('/api/stripe/payment-link', authMiddleware, async (req, res) => {
  const { machine_id, product_name, amount } = req.body;
  const machine = machineOf(req.user.id, machine_id);
  if (!machine) return res.status(404).json({ error: 'Machine introuvable' });

  const user = db.prepare('SELECT stripe_account_id FROM users WHERE id=?').get(req.user.id);

  // Si Stripe non configuré, on génère un lien fictif pour la démo
  if (!stripe || !user.stripe_account_id) {
    const fakeUrl = `${APP_URL}/pay-demo?machine=${machine_id}&product=${encodeURIComponent(product_name)}&amount=${amount}`;
    const id = uuidv4();
    db.prepare(`INSERT INTO payment_links (id,machine_id,stripe_link_id,url,amount,product_name,created_at) VALUES (?,?,?,?,?,?,?)`)
      .run(id, machine_id, null, fakeUrl, amount, product_name, now());
    return res.json({ url: fakeUrl, id });
  }

  const link = await stripe.paymentLinks.create({
    line_items: [{ price_data: { currency: 'eur', product_data: { name: `${product_name} — ${machine.name}` }, unit_amount: Math.round(amount * 100) }, quantity: 1 }],
    metadata: { machine_id, pairing_code: machine.pairing_code },
    application_fee_amount: Math.round(amount * 100 * 0.10)
  }, { stripeAccount: user.stripe_account_id });

  const id = uuidv4();
  db.prepare(`INSERT INTO payment_links (id,machine_id,stripe_link_id,url,amount,product_name,created_at) VALUES (?,?,?,?,?,?,?)`)
    .run(id, machine_id, link.id, link.url, amount, product_name, now());

  res.json({ url: link.url, id });
});

// ─── STRIPE WEBHOOK ──────────────────────────────────────────────────────────
app.post('/api/stripe/webhook', (req, res) => {
  if (!stripe) return res.json({ received: true });
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], STRIPE_WSEC);
  } catch (e) {
    return res.status(400).json({ error: `Webhook error: ${e.message}` });
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const machine_id = session.metadata?.machine_id;
    if (machine_id) {
      const machine = db.prepare('SELECT * FROM machines WHERE id=?').get(machine_id);
      if (machine) {
        db.prepare(`INSERT INTO sales (id,machine_id,product_name,quantity,amount,payment_id,payment_method,created_at) VALUES (?,?,?,?,?,?,?,?)`)
          .run(uuidv4(), machine_id, 'Paiement CB', 1, (session.amount_total || 0) / 100, session.payment_intent, 'card', now());
        pushToUser(machine.user_id, 'new_sale', { machine_id, amount: session.amount_total / 100 });
      }
    }
  }
  res.json({ received: true });
});

// ─── STATS GLOBALES ───────────────────────────────────────────────────────────
app.get('/api/stats/overview', authMiddleware, (req, res) => {
  const uid   = req.user.id;
  const today = now() - 86400;
  const week  = now() - 7 * 86400;
  const month = now() - 30 * 86400;

  const machines     = db.prepare('SELECT COUNT(*) as total, SUM(CASE WHEN status="online" THEN 1 ELSE 0 END) as online FROM machines WHERE user_id=?').get(uid);
  const salesToday   = db.prepare('SELECT COUNT(*) as count, COALESCE(SUM(s.amount),0) as revenue FROM sales s JOIN machines m ON m.id=s.machine_id WHERE m.user_id=? AND s.created_at>?').get(uid, today);
  const salesWeek    = db.prepare('SELECT COUNT(*) as count, COALESCE(SUM(s.amount),0) as revenue FROM sales s JOIN machines m ON m.id=s.machine_id WHERE m.user_id=? AND s.created_at>?').get(uid, week);
  const salesMonth   = db.prepare('SELECT COUNT(*) as count, COALESCE(SUM(s.amount),0) as revenue FROM sales s JOIN machines m ON m.id=s.machine_id WHERE m.user_id=? AND s.created_at>?').get(uid, month);
  const alertsNew    = db.prepare('SELECT COUNT(*) as count FROM alerts a JOIN machines m ON m.id=a.machine_id WHERE m.user_id=? AND a.status="new"').get(uid);

  const dailyRevenue = db.prepare(`
    SELECT strftime('%Y-%m-%d', datetime(s.created_at,'unixepoch')) as day, COALESCE(SUM(s.amount),0) as revenue, COUNT(*) as count
    FROM sales s JOIN machines m ON m.id=s.machine_id
    WHERE m.user_id=? AND s.created_at>?
    GROUP BY day ORDER BY day
  `).all(uid, month);

  const recentAlerts = db.prepare(`
    SELECT a.*, m.name as machine_name FROM alerts a JOIN machines m ON m.id=a.machine_id
    WHERE m.user_id=? AND a.status='new'
    ORDER BY a.created_at DESC LIMIT 5
  `).all(uid);

  res.json({ machines, salesToday, salesWeek, salesMonth, alertsNew, dailyRevenue, recentAlerts });
});

// ─── API HEALTH ───────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', version: '1.0.0', ts: now(), stripe: !!stripe });
});

// ─── DÉMO : injecter données de test ─────────────────────────────────────────
app.post('/api/demo/seed', authMiddleware, (req, res) => {
  const uid = req.user.id;
  const machines = db.prepare('SELECT * FROM machines WHERE user_id=?').all(uid);
  if (machines.length === 0) return res.json({ message: 'Ajoute d\'abord des machines' });

  const products = [
    { name: 'Café expresso', price: 0.80 },
    { name: 'Café crème', price: 1.00 },
    { name: 'Chocolat chaud', price: 1.20 },
    { name: 'Eau minérale', price: 0.50 },
    { name: 'Coca-Cola', price: 1.50 },
    { name: 'Sandwich jambon', price: 3.50 }
  ];

  const insertSale = db.prepare(`INSERT INTO sales (id,machine_id,product_name,quantity,amount,payment_method,created_at) VALUES (?,?,?,?,?,?,?)`);
  const insertAlert = db.prepare(`INSERT INTO alerts (id,machine_id,type,message,created_at) VALUES (?,?,?,?,?)`);

  const txn = db.transaction(() => {
    machines.forEach(m => {
      db.prepare('UPDATE machines SET status="online",last_seen=? WHERE id=?').run(now(), m.id);
      // 60 jours de ventes
      for (let d = 60; d >= 0; d--) {
        const dayTs = now() - d * 86400;
        const salesPerDay = Math.floor(Math.random() * 20) + 5;
        for (let i = 0; i < salesPerDay; i++) {
          const prod = products[Math.floor(Math.random() * products.length)];
          const ts = dayTs + Math.floor(Math.random() * 86400);
          insertSale.run(uuidv4(), m.id, prod.name, 1, prod.price, 'card', ts);
        }
      }
      // Quelques alertes
      insertAlert.run(uuidv4(), m.id, 'stock_low', 'Stock Café expresso bas (< 10 unités)', now() - 3600);
      insertAlert.run(uuidv4(), m.id, 'maintenance', 'Nettoyage préventif recommandé', now() - 7200);
    });
  });
  txn();

  res.json({ success: true, message: `Données de démo injectées pour ${machines.length} machine(s)` });
});

// ─── Fallback → app.html ─────────────────────────────────────────────────────
app.get('/app*', (req, res) => res.sendFile(path.join(__dirname, 'static', 'app.html')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'static', 'index.html')));

// ─── Marquer offline les machines silencieuses depuis 5 min ──────────────────
setInterval(() => {
  db.prepare('UPDATE machines SET status="offline" WHERE last_seen < ? AND status="online"')
    .run(now() - 300);
}, 60000);

// ─── Start ────────────────────────────────────────────────────────────────────
server.listen(PORT, () => {
  console.log(`🚀 VendCore — http://localhost:${PORT}`);
  console.log(`   Stripe : ${stripe ? '✅ configuré' : '⚠️  non configuré (mode démo)'}`);
  console.log(`   DB     : ${DB_PATH}`);
});
