import { exec } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import https from 'node:https';

export function registerRoutes(app, db) {
  // Vulnerable SQLi via 2-hop taint flow
  app.get('/users', (req, res) => {
    const rawId = req.query.id;
    const cleanId = rawId.trim();
    db.query(`SELECT * FROM users WHERE id = ${cleanId}`);
  });

  // Vulnerable Command Injection
  app.get('/ping', (req, res) => {
    const host = req.query.host;
    exec(`ping -c 1 ${host}`);
  });

  // Vulnerable eval & path traversal
  app.post('/run', (req, res) => {
    const expr = req.body.expr;
    eval(expr);
    res.sendFile(path.join('/uploads', req.body.file));
  });

  // Weak crypto & disabled TLS
  const digest = crypto.createHash('md5').update('data').digest('hex');
  https.get('https://internal.local', { rejectUnauthorized: false });

  // Suppressed inline finding (should NOT be reported)
  // sinkhound-ignore-next-line INJ-005
  eval('1 + 1');

  // Vulnerable secret (synthetic test value matching format)
  const dbUrl = 'postgres://admin:S3cr3tTestPass99@db.local:5432/app';
  return { digest, dbUrl };
}
