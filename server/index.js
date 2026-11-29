const { createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('path');
const express = require('express');
const { sendToSupport } = require('./support');

const app = express();
const PORT = process.env.PORT || 3000;
const publicDir = path.join(__dirname, '..', 'public');
const contactPage = readFileSync(path.join(publicDir, 'contact.html'), 'utf8');
const contactFormSecret = process.env.CONTACT_FORM_SECRET || randomBytes(32);
const minimumFormAgeMs = 3000;

function signFormTime(issuedAt) {
  return createHmac('sha256', contactFormSecret).update(issuedAt).digest();
}

function isMatureForm(token) {
  if (typeof token !== 'string') return false;

  const parts = /^(\d{13})\.([a-f0-9]{64})$/.exec(token);
  if (!parts) return false;

  const [, issuedAt, signature] = parts;
  return Date.now() - Number(issuedAt) >= minimumFormAgeMs &&
    timingSafeEqual(signFormTime(issuedAt), Buffer.from(signature, 'hex'));
}

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.get(['/contact', '/contact.html'], (req, res) => {
  const issuedAt = String(Date.now());
  const token = issuedAt + '.' + signFormTime(issuedAt).toString('hex');
  res.set('Cache-Control', 'no-store').send(contactPage.replace('CONTACT_FORM_TOKEN', token));
});

app.use(express.static(publicDir, { extensions: ['html'] }));

app.post('/contact', (req, res) => {
  const { companyWebsite, formToken, name, email, message } = req.body || {};
  if ((companyWebsite != null && companyWebsite !== '') || !isMatureForm(formToken)) {
    return res.json({ ok: true });
  }

  if (![name, email, message].every(value => typeof value === 'string' && value.trim())) {
    return res.status(400).json({ ok: false, error: 'Please fill in your name, email and message.' });
  }

  sendToSupport({ name: name.trim(), email: email.trim(), message: message.trim() });
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`Calico Media site running at http://localhost:${PORT}`);
});
