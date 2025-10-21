const express = require('express');
const dotenv = require('dotenv');
const crypto = require('crypto');
const axios = require('axios');
const { OAuth2Client } = require('google-auth-library');
const session = require('express-session');
const { Low } = require('lowdb');
const { JSONFile } = require('lowdb/node');

dotenv.config();

const app = express();
const port = 3000;

const adapter = new JSONFile('db.json');
const db = new Low(adapter, { users: {} });

const client = new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    process.env.REDIRECT_URI
);

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
}));

app.use(express.static('public'));

const algorithm = 'aes-256-gcm';
const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');

function encrypt(text) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv(algorithm, key, iv);
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decrypt(encryptedText) {
    const [ivHex, authTagHex, encryptedHex] = encryptedText.split(':');
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const encrypted = Buffer.from(encryptedHex, 'hex');
    const decipher = crypto.createDecipheriv(algorithm, key, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
}

app.get('/auth/google', (req, res) => {
    const url = client.generateAuthUrl({
        access_type: 'offline',
        prompt: 'consent',
        scope: ['profile', 'email'],
    });
    res.redirect(url);
});

app.get('/auth/google/callback', async (req, res) => {
    const { code } = req.query;
    try {
        const { tokens } = await client.getToken(code);
        const { access_token, refresh_token } = tokens;

        const userRes = await axios.get('https://www.googleapis.com/oauth2/v1/userinfo', {
            headers: { Authorization: `Bearer ${access_token}` },
        });
        const { id: googleId, email, picture: photoUrl } = userRes.data;

        db.data.users[googleId] = {
            email: encrypt(email),
            googleId: encrypt(googleId),
            photoUrl: encrypt(photoUrl),
            refreshToken: encrypt(refresh_token),
        };
        await db.write();

        req.session.googleId = googleId;
        res.redirect('/?from_callback=1');
    } catch (err) {
        console.error(err);
        res.status(500).send(err.message);
    }
});

app.get('/profile', async (req, res) => {
    const googleId = req.session.googleId;
    if (!googleId) return res.status(401).send('Unauthorized');

    const user = db.data.users[googleId];
    if (!user) return res.status(404).send('User not found');

    try {
        res.json({
            email: decrypt(user.email),
            googleId: decrypt(user.googleId),
            photoUrl: decrypt(user.photoUrl),
        });
    } catch (err) {
        res.status(500).send('Decryption failed');
    }
});

(async () => {
    try {
        await db.read();
        db.data ||= { users: {} };
        await db.write();

        app.listen(port, () => {
            console.log(`Server running at http://localhost:${port}`);
            console.log(`Open: http://localhost:${port}`);
        });
    } catch (err) {
        console.error('Startup error:', err);
        process.exit(1);
    }
})();