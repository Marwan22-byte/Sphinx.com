const express = require('express');
const mongoose = require('mongoose');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, param, query, validationResult } = require('express-validator');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
const nodemailer = require('nodemailer');
const path = require('path');
const fs = require('fs');

dotenv.config();

// Config
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || 'mongodb://localhost:27017/sphinx_v3';
const JWT_SECRET = process.env.JWT_SECRET || 'change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || '*';

// Connect DB
async function connectDB() {
  await mongoose.connect(MONGO_URI);
  console.log('✅ MongoDB connected');
}

// Mongoose models
const { Schema } = mongoose;

const userSchema = new Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true, lowercase: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['admin'], default: 'admin' }
}, { timestamps: true });

const Product = mongoose.model('Product', new Schema({
  name: { type: String, required: true },
  slug: { type: String, required: true, unique: true },
  category: { type: String, enum: ['import', 'export', 'chemicals', 'coal', 'supplies'], required: true, index: true },
  image: String,
  gallery: [String],
  shortDescription: String,
  description: String,
  specs: [{ key: String, value: String }],
  active: { type: Boolean, default: true }
}, { timestamps: true }));

const Message = mongoose.model('Message', new Schema({
  name: { type: String, required: true },
  email: { type: String, required: true },
  subject: { type: String, required: true },
  message: { type: String, required: true },
  source: { type: String, default: 'web' }
}, { timestamps: true }));

const User = mongoose.model('User', userSchema);

// Utils: validation handler
function handleValidation(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });
  next();
}

// Auth middleware
function auth(required = true) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) {
      if (required) return res.status(401).json({ message: 'Unauthorized' });
      req.user = null;
      return next();
    }
    try {
      req.user = jwt.verify(token, JWT_SECRET);
      next();
    } catch (e) {
      return res.status(401).json({ message: 'Invalid token' });
    }
  };
}

// Mailer (optional)
function getTransport() {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS } = process.env;
  if (!SMTP_HOST || !SMTP_PORT || !SMTP_USER || !SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT),
    secure: false,
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
}

// Express app
const app = express();
app.use(helmet());
app.use(express.json({ limit: '2mb' }));
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(morgan('dev'));

// Rate limit contact form
const limiter = rateLimit({ windowMs: 60 * 1000, max: 100 });
app.use('/api/messages', limiter);

// API: health
app.get('/api/health', (req, res) => res.json({ ok: true }));

// Auth: login
app.post('/api/auth/login',
  [ body('email').isEmail(), body('password').isLength({ min: 6 }) ],
  handleValidation,
  async (req, res) => {
    try {
      const { email, password } = req.body;
      const user = await User.findOne({ email });
      if (!user) return res.status(401).json({ message: 'Invalid credentials' });
      const ok = await bcrypt.compare(password, user.passwordHash);
      if (!ok) return res.status(401).json({ message: 'Invalid credentials' });
      const token = jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
      res.json({ token });
    } catch (e) {
      console.error(e); res.status(500).json({ message: 'Server error' });
    }
  }
);

// Products
app.get('/api/products',
  [ query('category').optional().isIn(['import','export','chemicals','coal','supplies']), query('q').optional().isString() ],
  handleValidation,
  async (req, res) => {
    try {
      const { category, q } = req.query;
      const filter = {};
      if (category) filter.category = category;
      if (q) filter.name = { $regex: q, $options: 'i' };
      const items = await Product.find(filter).sort({ createdAt: -1 });
      res.json(items);
    } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
  }
);

app.get('/api/products/all', async (req, res) => {
  try {
    const categories = ['import','export','chemicals','coal','supplies'];
    const result = {};
    await Promise.all(categories.map(async (cat) => {
      result[cat] = await Product.find({ category: cat, active: true }).limit(12).lean();
    }));
    res.json(result);
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});

app.get('/api/products/:slug', [ param('slug').isString() ], handleValidation, async (req, res) => {
  try {
    const item = await Product.findOne({ slug: req.params.slug });
    if (!item) return res.status(404).json({ message: 'Product not found' });
    res.json(item);
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});

// Admin product management
app.post('/api/products',
  auth(true),
  [ body('name').notEmpty(), body('slug').isSlug(), body('category').isIn(['import','export','chemicals','coal','supplies']) ],
  handleValidation,
  async (req, res) => {
    try {
      const exists = await Product.findOne({ slug: req.body.slug });
      if (exists) return res.status(409).json({ message: 'Slug already exists' });
      const p = await Product.create(req.body);
      res.status(201).json(p);
    } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
  }
);

app.put('/api/products/:slug',
  auth(true),
  [ param('slug').isString() ],
  handleValidation,
  async (req, res) => {
    try {
      const item = await Product.findOneAndUpdate({ slug: req.params.slug }, req.body, { new: true });
      if (!item) return res.status(404).json({ message: 'Product not found' });
      res.json(item);
    } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
  }
);

app.delete('/api/products/:slug', auth(true), [ param('slug').isString() ], handleValidation, async (req, res) => {
  try {
    const item = await Product.findOneAndDelete({ slug: req.params.slug });
    if (!item) return res.status(404).json({ message: 'Product not found' });
    res.json({ success: true });
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});

// Messages (contact form)
app.post('/api/messages',
  [
    body('name').trim().notEmpty(),
    body('email').isEmail(),
    body('subject').trim().notEmpty(),
    body('message').trim().isLength({ min: 10 })
  ],
  handleValidation,
  async (req, res) => {
    try {
      const msg = await Message.create(req.body);
      // Optional email notification
      const to = process.env.MAIL_TO || process.env.SMTP_USER;
      const transport = getTransport();
      if (transport && to) {
        try {
          await transport.sendMail({
            from: process.env.SMTP_USER,
            to,
            subject: 'New Contact Message',
            html: `<h2>New Contact Message</h2><p><b>Name:</b> ${msg.name}</p><p><b>Email:</b> ${msg.email}</p><p><b>Subject:</b> ${msg.subject}</p><p><b>Message:</b><br>${msg.message.replace(/\n/g,'<br>')}</p>`
          });
        } catch (err) { console.error('Mail send failed', err); }
      }
      res.status(201).json({ success: true, message: 'Message received', id: msg._id });
    } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
  }
);

// Admin message routes
app.get('/api/messages', auth(true), async (req, res) => {
  try {
    const items = await Message.find().sort({ createdAt: -1 });
    res.json(items);
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});
app.get('/api/messages/:id', auth(true), [ param('id').isMongoId() ], handleValidation, async (req, res) => {
  try {
    const item = await Message.findById(req.params.id);
    if (!item) return res.status(404).json({ message: 'Not found' });
    res.json(item);
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});
app.delete('/api/messages/:id', auth(true), [ param('id').isMongoId() ], handleValidation, async (req, res) => {
  try {
    const ok = await Message.findByIdAndDelete(req.params.id);
    res.json({ success: !!ok });
  } catch (e) { console.error(e); res.status(500).json({ message: 'Server error' }); }
});

// Static frontend
const publicDir = path.join(__dirname, 'public');
if (!fs.existsSync(publicDir)) {
  console.warn('⚠️  ./public does not exist. Create it and put your HTML/CSS/JS assets there.');
}
app.use(express.static(publicDir));

// 404 for API
app.use('/api/*', (req,res) => res.status(404).json({ message: 'API route not found' }));

// Start + CLI seed flags
async function start() {
  await connectDB();

  const argv = process.argv.slice(2);
  if (argv.includes('--seed-admin')) {
    await seedAdmin();
    process.exit(0);
  }
  if (argv.includes('--seed')) {
    await seedData();
    process.exit(0);
  }

  app.listen(PORT, () => {
    console.log(`🚀 Server listening on http://localhost:${PORT}`);
  });
}

// Seed admin
async function seedAdmin() {
  const email = process.env.SEED_ADMIN_EMAIL || 'admin@sphinx.com';
  const pass = process.env.SEED_ADMIN_PASSWORD || 'ChangeMe123!';
  const existing = await User.findOne({ email });
  if (existing) {
    console.log('Admin already exists:', email);
    return;
  }
  const hash = await bcrypt.hash(pass, 10);
  await User.create({ name: 'Admin', email, passwordHash: hash });
  console.log('✅ Admin created:', email, 'password:', pass);
}

// Seed demo data
async function seedData() {
  console.log('Seeding demo products...');
  await Product.deleteMany({});
  const items = [
    // EXPORT
    {
      name: 'Frozen Strawberries',
      slug: 'frozen-strawberries',
      category: 'export',
      image: 'https://i.postimg.cc/Gmqy3Zht/temp-Image-Uxbj-SR.avif',
      shortDescription: 'Premium-quality strawberries',
      specs: [
        { key: 'Types', value: 'Festival, Fortuna, Sweet Charley, Tamar, Florida' },
        { key: 'Packing', value: '10 punnets × 250g (2.5kg) and others' },
        { key: 'Season', value: 'Mid Nov – End May' }
      ]
    },
    { name: 'Egyptian Onion', slug: 'egyptian-onion', category: 'export', image: 'https://i.postimg.cc/VLwrqYJ5/temp-Image8-Mfs-Ou.avif', specs: [{ key: 'Size', value: '40–100 mm' }] },
    { name: 'Lemon', slug: 'lemon', category: 'export', image: 'https://i.postimg.cc/rsXdYTgn/temp-Image-EAVALC.avif', specs: [{ key: 'Packing', value: '15 KG Open Top' }] },
    { name: 'Orange', slug: 'orange', category: 'export', image: 'https://i.postimg.cc/rwFDHQCk/temp-Image-GSZRov.avif', specs: [{ key: 'Varieties', value: 'Navel, Valencia' }] },
    { name: 'Mango', slug: 'mango', category: 'export', image: 'https://i.postimg.cc/V6brRv90/temp-Image-KGl5-Rx.avif', specs: [{ key: 'Season', value: 'Mid June – November' }] },
    { name: 'Pomegranate', slug: 'pomegranate', category: 'export', image: 'https://i.postimg.cc/3rm00yJP/temp-Image-KVp-Grl.avif', specs: [{ key: 'Brix', value: '14–18%' }] },
    { name: 'Garlic', slug: 'garlic', category: 'export', image: 'https://ik.imagekit.io/Keroadel007/sphinx/WhatsApp%20Image%202025-06-29%20at%2016.05.35%20(1).jpeg' },
    { name: 'Egyptian Green Beans', slug: 'egyptian-green-beans', category: 'export', image: 'https://ik.imagekit.io/Keroadel007/sphinx/WhatsApp%20Image%202025-06-29%20at%2016.05.36%20(1).jpeg' },

    // IMPORT sample
    { name: 'Imported Apples', slug: 'imported-apples', category: 'import', image: 'https://images.unsplash.com/photo-1567306226416-28f0efdc88ce', specs: [{ key: 'Origin', value: 'Europe' }] },

    // CHEMICALS
    { name: 'Ethanol', slug: 'ethanol', category: 'chemicals', specs: [{ key: 'CAS', value: '64-17-5' }, { key: 'Formula', value: 'C2H5OH' }] },
    { name: 'Calcium Carbonate', slug: 'calcium-carbonate', category: 'chemicals', specs: [{ key: 'CaCO3', value: '85–90%' }] },

    // COAL
    { name: 'Thermal Coal', slug: 'thermal-coal', category: 'coal', specs: [{ key: 'GCV', value: '5500–6500 kcal/kg' }, { key: 'Ash', value: '≤ 12%' }, { key: 'Moisture', value: '≤ 10%' }] },
    { name: 'Anthracite Coal', slug: 'anthracite-coal', category: 'coal', specs: [{ key: 'Fixed Carbon', value: '80–95%' }, { key: 'Sulfur', value: '< 0.8%' }] },
    { name: 'BBQ Charcoal', slug: 'bbq-charcoal', category: 'coal', specs: [{ key: 'Type', value: 'Shisha/BBQ' }, { key: 'Ash', value: '< 4%' }] },

    // SUPPLIES
    { name: 'Salt', slug: 'salt', category: 'supplies', image: 'https://i.postimg.cc/C5TNc89W/temp-Image5g-Ynt-V.avif', shortDescription: 'Food grade & industrial' }
  ];

  await Product.insertMany(items);
  console.log('✅ Seeded demo products');
}

// Run
if (require.main === module) {
  (async () => {
    try {
      await start();
    } catch (e) {
      console.error('Startup error', e);
      process.exit(1);
    }
  })();
}
