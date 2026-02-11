const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const app = express();

app.use(express.json());
app.use(express.static('public'));
require("dotenv").config();
mongoose.connect(process.env.MONGO_URI)
    .then(() => console.log(' Connected to Al Mubarak Tanning DB'))
    .catch(err => console.error(' DB Error:', err));

// ─── CONFIG ──────────────────────────────────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET;

// Email config — update these with real Gmail credentials to enable notifications
const EMAIL_ENABLED = process.env.EMAIL_ENABLED; // Set to true once you configure below
const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const EMAIL_USER = process.env.EMAIL_USER;
const EMAIL_PASS = process.env.EMAIL_PASS;

// ─── SCHEMAS ─────────────────────────────────────────────────────────────────

const productSchema = new mongoose.Schema({
    name: String,
    price: Number,
    category: String,
    image: String,
    desc: String,
    stock: { type: Number, default: 10 }
});

const orderSchema = new mongoose.Schema({
    customerName: { type: String, required: true },
    customerEmail: { type: String, required: true },
    customerPhone: { type: String, required: true },
    shippingAddress: { type: String, required: true },
    items: Array,
    totalAmount: Number,
    paymentMethod: { type: String, default: 'COD' },
    status: { type: String, default: 'Pending' },
    createdAt: { type: Date, default: Date.now }
});

const userSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['admin', 'employee'], default: 'employee' },
    createdAt: { type: Date, default: Date.now }
});

const Product = mongoose.model('Product', productSchema);
const Order = mongoose.model('Order', orderSchema);
const User = mongoose.model('User', userSchema);

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────

function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(401).json({ error: 'Access denied. No token provided.' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(403).json({ error: 'Invalid or expired token.' });
    }
}

function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Admin access required.' });
    }
    next();
}

// ─── EMAIL HELPER ────────────────────────────────────────────────────────────

async function sendOrderNotification(order) {
    if (!EMAIL_ENABLED) {
        console.log(' [Email Disabled] Order notification skipped for Order:', order._id);
        return;
    }

    try {
        const transporter = nodemailer.createTransport({
            service: 'gmail',
            auth: { user: EMAIL_USER, pass: EMAIL_PASS }
        });

        const itemsList = order.items.map(i =>
            `• ${i.name} (Size: ${i.size}, Qty: ${i.quantity || 1}) — $${i.price}`
        ).join('\n');

        await transporter.sendMail({
            from: `"Al Mubarak Leather" <${EMAIL_USER}>`,
            to: ADMIN_EMAIL,
            subject: `🛒 New Order #${order._id} — $${order.totalAmount}`,
            text: `New Order Received!\n\n` +
                `Customer: ${order.customerName}\n` +
                `Email: ${order.customerEmail}\n` +
                `Phone: ${order.customerPhone}\n` +
                `Address: ${order.shippingAddress}\n\n` +
                `Items:\n${itemsList}\n\n` +
                `Total: $${order.totalAmount}\n` +
                `Payment: ${order.paymentMethod}\n\n` +
                `View on dashboard: http://localhost:3000/admin.html`
        });
        console.log(' Order notification email sent for:', order._id);
    } catch (err) {
        console.error(' Email send failed:', err.message);
    }
}

// ─── AUTH ENDPOINTS ──────────────────────────────────────────────────────────

// Check if any admin account exists (for first-time setup)
app.get('/api/auth/check-setup', async (req, res) => {
    const adminExists = await User.findOne({ role: 'admin' });
    res.json({ setupRequired: !adminExists });
});

// First-time admin setup (only works if no admin exists)
app.post('/api/auth/setup', async (req, res) => {
    try {
        const existingAdmin = await User.findOne({ role: 'admin' });
        if (existingAdmin) {
            return res.status(400).json({ error: 'Admin account already exists. Please login.' });
        }

        const { username, password } = req.body;
        if (!username || !password || password.length < 6) {
            return res.status(400).json({ error: 'Username and password (min 6 chars) are required.' });
        }

        const hashedPassword = await bcrypt.hash(password, 12);
        const admin = new User({ username, password: hashedPassword, role: 'admin' });
        await admin.save();

        res.status(201).json({ success: true, message: 'Admin account created successfully!' });
    } catch (err) {
        if (err.code === 11000) {
            return res.status(400).json({ error: 'Username already taken.' });
        }
        res.status(500).json({ error: 'Failed to create admin account.' });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ error: 'Username and password are required.' });
        }

        const user = await User.findOne({ username });
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const token = jwt.sign(
            { id: user._id, username: user.username, role: user.role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            success: true,
            token,
            user: { username: user.username, role: user.role }
        });
    } catch (err) {
        res.status(500).json({ error: 'Login failed.' });
    }
});

// Create employee account (admin only)
app.post('/api/auth/create-user', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { username, password, role } = req.body;
        if (!username || !password || password.length < 6) {
            return res.status(400).json({ error: 'Username and password (min 6 chars) are required.' });
        }

        const allowedRole = (role === 'admin') ? 'admin' : 'employee';
        const hashedPassword = await bcrypt.hash(password, 12);
        const newUser = new User({ username, password: hashedPassword, role: allowedRole });
        await newUser.save();

        res.status(201).json({ success: true, message: `${allowedRole} account '${username}' created.` });
    } catch (err) {
        if (err.code === 11000) {
            return res.status(400).json({ error: 'Username already taken.' });
        }
        res.status(500).json({ error: 'Failed to create user.' });
    }
});

// List all users (admin only)
app.get('/api/auth/users', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const users = await User.find({}, 'username role createdAt');
        res.json(users);
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch users.' });
    }
});

// Delete user (admin only, cannot delete self)
app.delete('/api/auth/users/:id', authenticateToken, requireAdmin, async (req, res) => {
    try {
        if (req.params.id === req.user.id) {
            return res.status(400).json({ error: 'Cannot delete your own account.' });
        }
        await User.findByIdAndDelete(req.params.id);
        res.json({ success: true, message: 'User deleted.' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to delete user.' });
    }
});

// ─── PRODUCT ENDPOINTS ──────────────────────────────────────────────────────

app.get('/api/products', async (req, res) => {
    try {
        const products = await Product.find();
        res.json(products);
    } catch (error) {
        res.status(500).json({ error: "Failed to fetch products" });
    }
});

app.get('/api/products/:category', async (req, res) => {
    try {
        const products = await Product.find({ category: req.params.category.toUpperCase() });
        res.json(products);
    } catch (error) {
        res.status(500).json({ error: "Failed to fetch products" });
    }
});

app.post('/api/seed-products', async (req, res) => {
    try {
        const products = [
            { name: 'Oxford Classic', category: 'SHOES', price: 285, image: 'https://images.unsplash.com/photo-1614252369475-531eba835eb1?w=500&q=80', desc: 'Timeless Oxford shoes in rich cognac leather, handstitched with Goodyear welt construction.' },
            { name: 'Chelsea Boots', category: 'SHOES', price: 325, image: 'https://images.unsplash.com/photo-1638247025967-b4e38f787b76?w=500&q=80', desc: 'Sleek Chelsea boots in burnished brown, featuring elastic side panels and premium calfskin.' },
            { name: 'Penny Loafers', category: 'SHOES', price: 245, image: 'https://images.unsplash.com/photo-1533867617858-e7b97e060509?w=500&q=80', desc: 'Classic penny loafers in hand-polished tan leather, perfect for casual elegance.' },
            { name: 'Brogue Wingtips', category: 'SHOES', price: 295, image: 'https://images.unsplash.com/photo-1449505278894-297fdb3edbc1?w=500&q=80', desc: 'Full brogue wingtips with intricate perforations, crafted from vintage-look leather.' },
            { name: 'Desert Boots', category: 'SHOES', price: 265, image: 'https://images.unsplash.com/photo-1542838132-92c53300491e?w=500&q=80', desc: 'Casual desert boots in soft suede leather with crepe rubber sole.' },
            { name: 'Monk Strap', category: 'SHOES', price: 310, image: 'https://images.unsplash.com/photo-1603808033192-082d6919d3e1?w=500&q=80', desc: 'Double monk strap shoes in deep burgundy, featuring hand-burnished finish.' },
            { name: 'Classic Biker', category: 'JACKETS', price: 495, image: 'https://images.unsplash.com/photo-1551028719-00167b16eac5?w=500&q=80', desc: 'Iconic biker jacket in supple lambskin with asymmetric zip and quilted shoulders.' },
            { name: 'Bomber Heritage', category: 'JACKETS', price: 445, image: 'https://images.unsplash.com/photo-1520975954732-35dd22299614?w=500&q=80', desc: 'Vintage-inspired bomber with ribbed cuffs and collar, crafted from premium nappa leather.' },
            { name: 'Café Racer', category: 'JACKETS', price: 475, image: 'https://images.unsplash.com/photo-1507679799987-c73779587ccf?w=500&q=80', desc: 'Minimalist café racer style with snap collar and clean lines in jet black.' },
            { name: 'Suede Trucker', category: 'JACKETS', price: 395, image: 'https://images.unsplash.com/photo-1591047139829-d91aecb6caea?w=500&q=80', desc: 'Authentic trucker jacket in buttery suede with classic chest pockets.' },
            { name: 'Aviator Flight', category: 'JACKETS', price: 525, image: 'https://images.unsplash.com/photo-1521223890158-f9f7c3d5d504?w=500&q=80', desc: 'Shearling-lined aviator jacket with distressed leather and fur collar.' },
            { name: 'Moto Cruiser', category: 'JACKETS', price: 465, image: 'https://images.unsplash.com/photo-1611312449408-fcece27cdbb7?w=500&q=80', desc: 'Relaxed moto jacket with armor-ready design in aged brown leather.' },
            { name: 'Long Trench', category: 'COATS', price: 695, image: 'https://images.unsplash.com/photo-1544022613-e87ca75a784a?w=500&q=80', desc: 'Elegant full-length trench coat in smooth calfskin with belted waist.' },
            { name: 'Car Coat', category: 'COATS', price: 595, image: 'https://images.unsplash.com/photo-1594938298603-c8148c4dae35?w=500&q=80', desc: 'Mid-length car coat in rich mahogany leather with satin lining.' },
            { name: 'Overcoat Premium', category: 'COATS', price: 745, image: 'https://images.unsplash.com/photo-1539533018447-63fcce2678e3?w=500&q=80', desc: 'Luxurious overcoat in Italian lambskin with peak lapels and deep pockets.' },
            { name: 'Military Leather', category: 'COATS', price: 625, image: 'https://images.unsplash.com/photo-1548126032-079a0fb0099d?w=500&q=80', desc: 'Military-inspired double-breasted coat with brass buttons and epaulettes.' },
            { name: 'Executive Briefcase', category: 'BAGS', price: 385, image: 'https://images.unsplash.com/photo-1548036328-c9fa89d128fa?w=500&q=80', desc: 'Professional briefcase in full-grain leather with laptop compartment and brass hardware.' },
            { name: 'Weekender Duffel', category: 'BAGS', price: 425, image: 'https://images.unsplash.com/photo-1553062407-98eeb64c6a62?w=500&q=80', desc: 'Spacious weekender with shoe compartment and adjustable canvas strap.' },
            { name: 'Messenger Classic', category: 'BAGS', price: 295, image: 'https://images.unsplash.com/photo-1473188588951-666fce8e7c68?w=500&q=80', desc: 'Vintage messenger bag with magnetic closure and multiple organizer pockets.' },
            { name: 'Backpack Urban', category: 'BAGS', price: 345, image: 'https://images.unsplash.com/photo-1622560480605-d83c853bc5c3?w=500&q=80', desc: 'Modern leather backpack with padded straps and secure zip compartments.' },
            { name: 'Doctor Bag', category: 'BAGS', price: 465, image: 'https://images.unsplash.com/photo-1584917865442-de89df76afd3?w=500&q=80', desc: 'Classic doctor bag with frame opening and brass lock closure.' },
            { name: 'Tote Minimalist', category: 'BAGS', price: 275, image: 'https://images.unsplash.com/photo-1590874103328-eac38a683ce7?w=500&q=80', desc: 'Clean-lined tote in pebbled leather with leather-wrapped handles.' }
        ];

        await Product.deleteMany({});
        await Product.insertMany(products);
        res.json({ success: true, message: `Seeded ${products.length} products successfully!` });
    } catch (error) {
        console.error("Seed Error:", error);
        res.status(500).json({ error: "Failed to seed products" });
    }
});

// ─── CHECKOUT ────────────────────────────────────────────────────────────────

app.post('/api/checkout-cod', async (req, res) => {
    try {
        const { customerName, customerEmail, customerPhone, shippingAddress, items, totalAmount } = req.body;

        if (!customerName || !customerEmail || !customerPhone || !shippingAddress || !items || !items.length) {
            return res.status(400).json({
                success: false,
                error: "Missing required fields: Email and shipping details are mandatory."
            });
        }

        const newOrder = new Order({
            customerName, customerEmail, customerPhone, shippingAddress, items, totalAmount
        });

        await newOrder.save();

        // Send email notification to admin
        sendOrderNotification(newOrder);

        res.status(201).json({
            success: true,
            message: "Order placed successfully!",
            orderId: newOrder._id
        });
    } catch (error) {
        console.error("Order Save Error:", error);
        res.status(500).json({
            success: false,
            error: "Internal Server Error. Please ensure your database is connected."
        });
    }
});

// ─── ADMIN ENDPOINTS ─────────────────────────────────────────────────────────

// Get dashboard stats (admin only)
app.get('/api/admin/stats', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const totalOrders = await Order.countDocuments();
        const pendingOrders = await Order.countDocuments({ status: 'Pending' });
        const confirmedOrders = await Order.countDocuments({ status: 'Confirmed' });
        const shippedOrders = await Order.countDocuments({ status: 'Shipped' });
        const deliveredOrders = await Order.countDocuments({ status: 'Delivered' });

        const revenueResult = await Order.aggregate([
            { $group: { _id: null, total: { $sum: '$totalAmount' } } }
        ]);
        const totalRevenue = revenueResult.length > 0 ? revenueResult[0].total : 0;

        // Revenue for today
        const todayStart = new Date();
        todayStart.setHours(0, 0, 0, 0);
        const todayRevenueResult = await Order.aggregate([
            { $match: { createdAt: { $gte: todayStart } } },
            { $group: { _id: null, total: { $sum: '$totalAmount' } } }
        ]);
        const todayRevenue = todayRevenueResult.length > 0 ? todayRevenueResult[0].total : 0;

        res.json({
            totalOrders, pendingOrders, confirmedOrders, shippedOrders, deliveredOrders,
            totalRevenue, todayRevenue
        });
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch stats.' });
    }
});

// Get all orders (both admin and employee)
app.get('/api/admin/orders', authenticateToken, async (req, res) => {
    try {
        const orders = await Order.find().sort({ createdAt: -1 });
        res.json(orders);
    } catch (err) {
        res.status(500).json({ error: 'Failed to fetch orders.' });
    }
});

// Update order status (admin only)
app.patch('/api/admin/orders/:id/status', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const { status } = req.body;
        const validStatuses = ['Pending', 'Confirmed', 'Shipped', 'Delivered', 'Cancelled'];
        if (!validStatuses.includes(status)) {
            return res.status(400).json({ error: `Invalid status. Must be one of: ${validStatuses.join(', ')}` });
        }

        const order = await Order.findByIdAndUpdate(
            req.params.id,
            { status },
            { new: true }
        );

        if (!order) {
            return res.status(404).json({ error: 'Order not found.' });
        }

        res.json({ success: true, order });
    } catch (err) {
        res.status(500).json({ error: 'Failed to update order status.' });
    }
});

// Delete order (admin only)
app.delete('/api/admin/orders/:id', authenticateToken, requireAdmin, async (req, res) => {
    try {
        await Order.findByIdAndDelete(req.params.id);
        res.json({ success: true, message: 'Order deleted.' });
    } catch (err) {
        res.status(500).json({ error: 'Failed to delete order.' });
    }
});

// ─── START ───────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(` Server running on port ${PORT}`));