import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
export async function leaderboardDatabase() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(await readFile(new URL('../../leaderboard/drizzle/0000_scores.sql',import.meta.url),'utf8'));
  sqlite.exec(await readFile(new URL('../../leaderboard/drizzle/0001_relay.sql',import.meta.url),'utf8'));
  return {
    sqlite,
    prepare(query) {
      let params=[];
      const statement=sqlite.prepare(query);
      const api={
        bind(...values) {params=values; return api},
        async first() {return statement.get(...params) || null},
        async all() {return {results:statement.all(...params)}},
        async run() {return statement.run(...params)},
      };
      return api;
    },
  };
}
