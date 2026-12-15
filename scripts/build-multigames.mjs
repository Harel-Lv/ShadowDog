import { build } from 'esbuild';
import { readdir, readFile, writeFile, mkdir, rm, copyFile, stat } from 'node:fs/promises';
import { dirname, join, resolve, basename, extname, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const client = join(root, 'client');
const output = join(root, 'dist', 'multigames');
const sdkRoot = dirname(fileURLToPath(import.meta.resolve('@multigames/sdk/package.json')));
const sdkPackage = JSON.parse(await readFile(join(sdkRoot, 'package.json'), 'utf8'));
if (sdkPackage.version !== '0.0.2') throw new Error('Expected @multigames/sdk 0.0.2');

async function collect(directory, prefix = '') {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = prefix + entry.name;
    if (entry.isDirectory()) files.push(...await collect(join(directory, entry.name), path + '/'));
    else if (['.js', '.css', '.png', '.ogg'].includes(extname(entry.name))) files.push(path);
  }
  return files;
}

await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
const files = await collect(client);
const names = new Map(files.map((file) => [file, file.replaceAll('/', '__').replaceAll(' ', '_')]));
if (new Set(names.values()).size !== files.length) throw new Error('Flattened filenames collide');
names.set('multigames-sdk.js', 'multigames-sdk.js');
function flattenReferences(text, source = '') {
  return text.replace(/(["'`])([^"'`\r\n]+)\1/g, (original, quote, value) => {
    let decoded;
    try { decoded = decodeURIComponent(value); } catch { return original; }
    const path = posix.normalize(posix.join(posix.dirname(source), decoded));
    const name = names.get(path);
    return name ? quote + './' + name + quote : original;
  });
}
for (const path of files) {
  const destination = join(output, names.get(path));
  if (['.js', '.css'].includes(extname(path))) {
    await writeFile(destination, flattenReferences(await readFile(join(client, path), 'utf8'), path));
  } else await copyFile(join(client, path), destination);
}

for (const [source, entry] of [['race.html', 'index.html'], ['game.html', 'solo.html']]) {
  let html = flattenReferences(await readFile(join(client, source), 'utf8'), source);
  const start = html.indexOf('    <script>');
  const end = html.indexOf('    <script type="module"', start);
  if (start < 0 || end < 0) throw new Error('Game config script was not found');
  html = html.slice(0, start) + `    <script>
      window.SHADOWDOG_CONFIG = {
        platform: 'multigames',
        bgmTrackSrc: '${names.get('assets/WhatsApp Ptt 2026-02-14 at 20.46.51.ogg')}'
      };
    </script>
` + html.slice(end);
  await writeFile(join(output, entry), html);
}
await copyFile(join(sdkRoot, 'dist', 'index.js'), join(output, 'multigames-sdk.js'));
await copyFile(join(client, 'assets/tool_image/shadowdogfront.png'), join(output, 'thumbnail.png'));

// Keep the launcher and both screens together even when an older JS file is cached.
const race = await readFile(join(output, 'index.html'), 'utf8');
const solo = await readFile(join(output, 'solo.html'), 'utf8');
const body = html => html.slice(html.indexOf('<body>') + 6, html.indexOf('    <script>'));
const launcher = await build({
  stdin: {
    contents: await readFile(join(root, 'scripts/launch-multigames.js'), 'utf8'),
    resolveDir: output,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['./multigames-sdk.js', './race__rules.js'],
});
const head = race.slice(0, race.indexOf('<body>')).replace('href="./race__style.css"', 'id="race-css" href="./race__style.css"');
const config = race.slice(race.indexOf('    <script>'), race.indexOf('    <script type="module"'));
await writeFile(join(output, 'index.html'), `${head}<body>
  <p role="status">Loading Shadow Dog…</p>
  <template id="solo-screen">${body(solo)}</template>
  <template id="race-screen">${body(race)}</template>
  ${config}
  <script type="module">${launcher.outputFiles[0].text}</script>
</body></html>`);

const entries = await readdir(output);
let totalAssets = 0;
for (const name of entries) {
  const info = await stat(join(output, name));
  if (!info.isFile()) throw new Error('Upload folder must be flat');
  if (name === 'index.html') {
    if (info.size > 2 * 1024 * 1024) throw new Error('index.html exceeds 2 MB');
  } else totalAssets += info.size;
}
if (totalAssets > 20 * 1024 * 1024) throw new Error('Assets exceed 20 MB');
console.log(`Built ${basename(output)}: ${entries.length} files, ${(totalAssets / 1024 / 1024).toFixed(2)} MB assets. SDK ${sdkPackage.version}.`);
