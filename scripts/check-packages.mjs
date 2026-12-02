// Checks what `npm publish` would upload for the public SDK packages. Run after building them.
// The same file runs in this monorepo (sdks/*) and in the public github.com/authxi/js (packages/*).
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const base = existsSync(path.join(root, 'packages/js/package.json')) ? 'packages' : 'sdks';
const packages = [
    { dir: `${base}/js`, extra: ['dist/cdn/authxi.js', 'dist/cdn/authxi.js.map'] },
    { dir: `${base}/react`, extra: [] },
    { dir: `${base}/node`, extra: [] },
];

const allowed = (file) => file === 'package.json' || file === 'README.md' || file === 'LICENSE' || file.startsWith('dist/');
const problems = [];
const rows = [];

for (const { dir, extra } of packages) {
    const cwd = path.join(root, dir);
    const pkg = JSON.parse(readFileSync(path.join(cwd, 'package.json'), 'utf8'));
    const fail = (message) => problems.push(`${pkg.name}: ${message}`);

    // npm prints the lifecycle scripts' output before the JSON.
    const out = execFileSync('npm', ['pack', '--dry-run', '--json'], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const [result] = JSON.parse(out.slice(out.indexOf('[')));
    const files = new Set(result.files.map((f) => f.path));

    if (pkg.private) fail('is private');
    if (pkg.publishConfig?.access !== 'public') fail('publishConfig.access is not "public"');
    for (const file of files) if (!allowed(file)) fail(`ships ${file}`);

    const targets = Object.values(pkg.exports)
        .flatMap((entry) =>
            typeof entry === 'string'
                ? [entry]
                : Object.entries(entry)
                      .filter(([condition]) => condition !== '@authxi/source')
                      .map(([, target]) => target),
        )
        .map((target) => target.replace(/^\.\//, ''));
    for (const file of new Set(['README.md', 'LICENSE', pkg.main, pkg.types, ...targets, ...extra].map((f) => f.replace(/^\.\//, '')))) {
        if (!files.has(file)) fail(`is missing ${file}`);
    }
    for (const [name, range] of Object.entries(pkg.dependencies ?? {})) {
        if (name.startsWith('@authxi/') && !/^\^\d/.test(range))
            fail(`depends on ${name}@${range}, which npm users can't resolve to a release`);
    }
    if (pkg.name === '@authxi/js' && !readFileSync(path.join(cwd, 'dist/cdn/authxi.js'), 'utf8').startsWith('var Authxi=')) {
        fail('dist/cdn/authxi.js does not define window.Authxi');
    }

    rows.push([`${pkg.name}@${pkg.version}`, String(result.entryCount), kb(result.size), kb(result.unpackedSize)]);
}

const header = ['package', 'files', 'packed', 'unpacked'];
const widths = header.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
for (const row of [header, ...rows]) console.log(row.map((cell, i) => cell.padEnd(widths[i])).join('  '));

if (problems.length > 0) {
    console.error(`\n${problems.join('\n')}`);
    process.exit(1);
}

function kb(bytes) {
    return `${(bytes / 1024).toFixed(1)} kB`;
}
