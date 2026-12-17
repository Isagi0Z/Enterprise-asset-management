import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const FORBIDDEN_PATTERNS = [
  /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
  /AKIA[0-9A-Z]{16}/,
  /ghp_[A-Za-z0-9]{36}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/,
];

function getFilesToScan() {
  const tracked = execFileSync('git', ['ls-files'], { encoding: 'utf8' })
    .split(/\r?\n/)
    .map((f) => f.trim())
    .filter(Boolean);
  const untracked = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], {
    encoding: 'utf8',
  })
    .split(/\r?\n/)
    .map((f) => f.trim())
    .filter(Boolean);
  return [...new Set([...tracked, ...untracked])];
}

const files = getFilesToScan();
const violations = [];

for (const rel of files) {
  if (/^\.env(?!\.example$)/.test(rel) || /\.(pem|key|p12|jks)$/i.test(rel)) {
    violations.push(`Forbidden secret file present in workspace: ${rel}`);
    continue;
  }
  if (/\.(png|jpg|jpeg|gif|ico|woff2?)$/i.test(rel) || rel === 'scripts/secret-scan.mjs') {
    continue;
  }
  const content = readFileSync(resolve(process.cwd(), rel), 'utf8');
  for (const pat of FORBIDDEN_PATTERNS) {
    if (pat.test(content)) {
      violations.push(`Secret pattern ${pat.source} matched in ${rel}`);
    }
  }
}

if (violations.length > 0) {
  for (const v of violations) {
    console.error(`SECRET SCAN VIOLATION: ${v}`);
  }
  process.exit(1);
}

console.log(`Secret scan passed (${files.length} files checked).`);
