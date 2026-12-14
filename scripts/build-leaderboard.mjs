import { build } from 'esbuild';
import { mkdir } from 'node:fs/promises';
await mkdir(new URL('../leaderboard/dist/server/',import.meta.url),{recursive:true});
await build({
  entryPoints:[new URL('../server/ranked/worker.mjs',import.meta.url).pathname],
  outfile:new URL('../leaderboard/dist/server/index.js',import.meta.url).pathname,
  bundle:true,format:'esm',platform:'browser',
});
console.log('Built the leaderboard Worker with shared competition rules.');
