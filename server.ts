import express from 'express';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

// In-memory replay guard for verified Razorpay payment IDs
const verifiedPaymentIds = new Set<string>();

const CATEGORY_SLUGS = [
  'wedding-planning',
  'tent-house',
  'catering-services',
  'halwai-sweet-services',
  'wedding-decoration',
  'flower-decoration',
  'stage-decoration',
  'lighting-services',
  'dj-sound-system',
  'photography',
  'videography',
  'makeup-artist',
  'bridal-services',
  'wedding-venue',
  'banquet-hall',
  'birthday-party-planning',
  'corporate-events',
  'religious-events',
  'event-equipment-rental',
  'other-event-services',
];

const STATIC_ROUTES = [
  '/',
  '/about',
  '/services',
  '/search',
  '/plans',
  '/vendor-register',
  '/register',
  '/login',
  '/contact',
  '/help',
  '/faq',
  '/privacy-policy',
  '/terms-and-conditions',
  '/refund-policy',
  '/cancellation-policy',
  '/vendor-agreement',
];

async function createServer() {
  const app = express();
  app.set('trust proxy', 1);

  // Raw body capture for Razorpay webhook signature verification
  app.post(
    '/api/payments/razorpay/webhook',
    express.raw({ type: 'application/json' }),
    (req, res) => {
      const webhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
      if (!webhookSecret) {
        return res.status(503).json({
          error: 'Razorpay webhook secret is not configured on the server.',
        });
      }

      const signature = req.headers['x-razorpay-signature'];
      if (typeof signature !== 'string' || !signature) {
        return res.status(400).json({ error: 'Missing X-Razorpay-Signature header.' });
      }

      const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body || {}));
      const expected = crypto
        .createHmac('sha256', webhookSecret)
        .update(rawBody)
        .digest('hex');

      const sigBuf = Buffer.from(signature, 'utf8');
      const expBuf = Buffer.from(expected, 'utf8');

      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return res.status(401).json({ error: 'Invalid webhook signature.' });
      }

      try {
        const event = JSON.parse(rawBody.toString('utf8'));
        const paymentId = event?.payload?.payment?.entity?.id;
        if (typeof paymentId === 'string') {
          verifiedPaymentIds.add(paymentId);
        }
        return res.status(200).json({ received: true, event: event?.event || 'unknown' });
      } catch {
        return res.status(400).json({ error: 'Invalid webhook JSON payload.' });
      }
    }
  );

  app.use(express.json({ limit: '1mb' }));

  // Health & gateway status (never exposes secrets)
  app.get('/api/health', (_req, res) => {
    const razorpayConfigured = Boolean(
      process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
    );
    res.json({
      status: 'ok',
      service: 'EventMitra API',
      razorpayConfigured,
    });
  });

  app.get('/api/payments/gateway-status', (_req, res) => {
    const keyId = process.env.RAZORPAY_KEY_ID || '';
    const keySecret = process.env.RAZORPAY_KEY_SECRET || '';
    const configured = Boolean(keyId && keySecret);
    res.json({
      configured,
      provider: 'razorpay',
      keyId: configured ? keyId : null,
      supportedMethods: ['UPI', 'Debit Cards', 'Credit Cards', 'Net Banking', 'Wallets'],
      manualUpi: {
        upiId: '6263276918@ybl',
        payeeName: 'RAVI PANORE',
        app: 'PhonePe',
      },
    });
  });

  // Server-side Razorpay order creation
  app.post('/api/payments/razorpay/create-order', async (req, res) => {
    const keyId = process.env.RAZORPAY_KEY_ID;
    const keySecret = process.env.RAZORPAY_KEY_SECRET;

    if (!keyId || !keySecret) {
      return res.status(503).json({
        configured: false,
        error:
          'Online payment gateway (Razorpay) requires RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET configured on the server. Please use Manual PhonePe UPI (6263276918@ybl) or add Razorpay environment variables.',
      });
    }

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Authentication required to create payment order.' });
    }

    const { amountInr, receipt, notes } = req.body ?? {};
    const numericAmount = Number(amountInr);
    if (!Number.isFinite(numericAmount) || numericAmount < 1 || numericAmount > 5000000) {
      return res.status(400).json({ error: 'Invalid payment amount.' });
    }

    const sanitizedReceipt =
      typeof receipt === 'string'
        ? receipt.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40)
        : `EM_${Date.now()}`;

    try {
      const credentials = Buffer.from(`${keyId}:${keySecret}`).toString('base64');
      const rzpResponse = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: `Basic ${credentials}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: Math.round(numericAmount * 100), // paise
          currency: 'INR',
          receipt: sanitizedReceipt,
          notes: typeof notes === 'object' && notes !== null ? notes : {},
        }),
      });

      const data = await rzpResponse.json();
      if (!rzpResponse.ok) {
        return res.status(rzpResponse.status).json({
          error: data?.error?.description || 'Failed to create Razorpay order.',
        });
      }

      return res.json({
        orderId: data.id,
        amount: data.amount,
        currency: data.currency,
        keyId,
      });
    } catch {
      return res.status(502).json({ error: 'Unable to reach Razorpay Orders API.' });
    }
  });

  // Server-side Razorpay signature verification
  app.post('/api/payments/razorpay/verify', (req, res) => {
    const keySecret = process.env.RAZORPAY_KEY_SECRET;
    if (!keySecret) {
      return res.status(503).json({
        verified: false,
        error: 'Razorpay secret is not configured on the server.',
      });
    }

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ verified: false, error: 'Authentication required.' });
    }

    const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body ?? {};
    if (
      typeof razorpay_order_id !== 'string' ||
      typeof razorpay_payment_id !== 'string' ||
      typeof razorpay_signature !== 'string' ||
      !razorpay_order_id ||
      !razorpay_payment_id ||
      !razorpay_signature
    ) {
      return res.status(400).json({ verified: false, error: 'Missing required signature fields.' });
    }

    if (verifiedPaymentIds.has(razorpay_payment_id)) {
      return res.status(409).json({
        verified: false,
        duplicate: true,
        error: 'This payment ID has already been processed.',
      });
    }

    const expectedSignature = crypto
      .createHmac('sha256', keySecret)
      .update(`${razorpay_order_id}|${razorpay_payment_id}`)
      .digest('hex');

    const sigBuf = Buffer.from(razorpay_signature, 'utf8');
    const expBuf = Buffer.from(expectedSignature, 'utf8');

    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return res.status(400).json({
        verified: false,
        error: 'Payment signature verification failed.',
      });
    }

    verifiedPaymentIds.add(razorpay_payment_id);
    return res.json({
      verified: true,
      razorpayOrderId: razorpay_order_id,
      razorpayPaymentId: razorpay_payment_id,
    });
  });

  // SEO robots.txt
  app.get('/robots.txt', (req, res) => {
    const baseUrl = process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
      ? process.env.APP_URL.replace(/\/$/, '')
      : `${req.protocol}://${req.get('host')}`;
    res.type('text/plain').send(
      `User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /customer/dashboard\nDisallow: /vendor/dashboard\nSitemap: ${baseUrl}/sitemap.xml\n`
    );
  });

  // SEO sitemap.xml
  app.get('/sitemap.xml', (req, res) => {
    const baseUrl = process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
      ? process.env.APP_URL.replace(/\/$/, '')
      : `${req.protocol}://${req.get('host')}`;
    const today = new Date().toISOString().split('T')[0];
    const allPaths = [
      ...STATIC_ROUTES,
      ...CATEGORY_SLUGS.map((slug) => `/services/${slug}`),
    ];
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${allPaths
  .map(
    (route) => `  <url>
    <loc>${baseUrl}${route}</loc>
    <lastmod>${today}</lastmod>
    <changefreq>${route === '/' ? 'daily' : 'weekly'}</changefreq>
    <priority>${route === '/' ? '1.0' : route.startsWith('/services') ? '0.8' : '0.7'}</priority>
  </url>`
  )
  .join('\n')}
</urlset>`;
    res.type('application/xml').send(xml);
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distPath, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`EventMitra server running on http://0.0.0.0:${PORT}`);
  });
}

createServer().catch((err) => {
  console.error('Failed to start EventMitra server:', err);
  process.exit(1);
});
