import crypto from 'node:crypto';
import { execFile } from 'node:child_process';

// Placeholder credentials should NOT trigger secret rules
export const config = {
  apiKey: 'your_api_key_here',
  token: process.env.API_TOKEN,
  password: 'changeme',
};

// Commented-out dangerous code should NOT trigger non-secret rules
// eval(req.body.input);
// db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);

export function safeHandler(db, userId, host) {
  db.query('SELECT * FROM users WHERE id = $1', [userId]);
  execFile('ping', ['-c', '1', host], { shell: false });
  const hash = crypto.createHash('sha256').update(userId).digest('hex');
  const randomToken = crypto.randomBytes(32).toString('hex');
  return { hash, randomToken };
}
