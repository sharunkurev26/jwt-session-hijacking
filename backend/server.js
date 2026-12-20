const express = require('express');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: 'http://localhost:5173', credentials: true }));

const WEAK_SECRET = 'secret123';
const STRONG_SECRET = crypto.randomBytes(64).toString('hex');

// In-memory store for refresh token rotation (no heavy DB required)
const validRefreshTokens = new Set();

// 1. LOGIN: Issues token based on mode
app.post('/api/login', (req, res) => {
  const { username = 'student', mode = 'vulnerable' } = req.body;
  const payload = { sub: username, role: 'user' };

  if (mode === 'vulnerable') {
    const token = jwt.sign(payload, WEAK_SECRET, { algorithm: 'HS256', expiresIn: '30d' });
    // Vulnerable: No httpOnly, no sameSite, readable by JavaScript
    res.cookie('session_token', token, { httpOnly: false, sameSite: 'lax' });
    return res.json({ mode, token, message: 'Issued weak 30d JWT in readable cookie' });
  }

  // Hardened: Short-lived access token + Refresh token in HttpOnly cookie
  const accessToken = jwt.sign(payload, STRONG_SECRET, { algorithm: 'HS256', expiresIn: '60s' });
  const refreshToken = crypto.randomBytes(32).toString('hex');
  validRefreshTokens.add(refreshToken);

  res.cookie('refresh_token', refreshToken, {
    httpOnly: true,
    sameSite: 'strict',
    secure: false, // Set true in production HTTPS
    path: '/api/refresh'
  });

  res.json({ mode, accessToken, message: 'Issued 60s Access Token + HttpOnly Refresh Token' });
});

// 2. PROTECTED ROUTE: Verify token based on mode
app.get('/api/profile', (req, res) => {
  const mode = req.headers['x-mode'] || 'vulnerable';
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ')
    ? authHeader.split(' ')[1]
    : req.cookies.session_token;

  if (!token) return res.status(401).json({ error: 'No token provided' });

  if (mode === 'vulnerable') {
    try {
      const parts = token.split('.');
      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
      // Vulnerable flaw: Accepts "alg: none" without verifying signature
      if (header.alg === 'none') {
        const decoded = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
        return res.json({ access: 'GRANTED (Bypassed via alg: none!)', user: decoded });
      }
      const verified = jwt.verify(token, WEAK_SECRET);
      return res.json({ access: 'GRANTED (Weak secret)', user: verified });
    } catch (err) {
      return res.status(401).json({ error: err.message });
    }
  }

  // Hardened: Strictly enforce HS256 and strong secret
  try {
    const verified = jwt.verify(token, STRONG_SECRET, { algorithms: ['HS256'] });
    return res.json({ access: 'GRANTED (Verified strictly)', user: verified });
  } catch (err) {
    return res.status(401).json({ error: `Blocked by Hardened Check: ${err.message}` });
  }
});

// 3. REFRESH ROTATION: Single-use refresh token
app.post('/api/refresh', (req, res) => {
  const oldRefresh = req.cookies.refresh_token;
  if (!oldRefresh || !validRefreshTokens.has(oldRefresh)) {
    return res.status(403).json({ error: 'Invalid or already-rotated refresh token (Replay blocked!)' });
  }

  // Rotate: Delete old, issue new
  validRefreshTokens.delete(oldRefresh);
  const newRefresh = crypto.randomBytes(32).toString('hex');
  validRefreshTokens.add(newRefresh);

  const newAccess = jwt.sign({ sub: 'student', role: 'user' }, STRONG_SECRET, {
    algorithm: 'HS256',
    expiresIn: '60s'
  });

  res.cookie('refresh_token', newRefresh, {
    httpOnly: true,
    sameSite: 'strict',
    secure: false,
    path: '/api/refresh'
  });

  res.json({ accessToken: newAccess, message: 'Token rotated successfully' });
});

app.listen(5000, () => console.log('JWT Playground API running on http://localhost:5000'));