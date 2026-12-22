/**
 * Construction des listes de menaces distribuées à l'extension (ADR-0002, ADR-0004).
 * Prévu pour tourner toutes les heures dans GitHub Actions (dépôt public guardian-shield-lists).
 *
 * Usage :
 *   node --experimental-strip-types tools/lists/build-lists.ts [--out dist-lists] [--cache .work]
 * Variables d'environnement :
 *   GW_LIST_SIGNING_KEY  clé privée Ed25519 (PKCS8, base64). Sans elle, les listes ne sont pas signées.
 *   GW_OFFLINE=1         utiliser uniquement les fichiers déjà présents dans le cache.
 *
 * Sources (licences vérifiées en Phase 0) :
 *   - Phishing.Database (MIT) : domaines et liens de phishing actifs.
 *   - phishunt.io (CC0 1.0) : phishing détecté dans les dernières 24 h.
 *   - Chrome UX Report, top 1M (CC BY 4.0) via github.com/zakird/crux-top-lists : sites populaires,
 *     utilisés pour ÉVITER les faux positifs (jamais pour bloquer).
 */
import { pathToFileURL } from 'node:url';
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { existsSync, mkdirSync, statSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { isOfficial } from '../../src/engine/brands.ts';
import { urlSignals } from '../../src/engine/heuristics/url-signals.ts';
import { CompactSet, ListKind, normalizeUrlKey } from '../../src/engine/lists.ts';
import { userContentPlatformOf } from '../../src/engine/platforms.ts';
import { parseUrl, registrableDomain } from '../../src/engine/url.ts';

const SOURCES = {
  pdbDomains: 'https://phish.co.za/latest/phishing-domains-ACTIVE.txt',
  pdbLinks: 'https://phish.co.za/latest/phishing-links-ACTIVE.txt',
  crux: 'https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz',
  // phishunt.io (CC0 1.0) : phishing des dernières 24 h, mis à jour toutes les heures.
  phishunt: 'https://raw.githubusercontent.com/0xDanielLopez/phishunt-feed/main/feed.txt',
} as const;

/** Rang CrUX maximal pour qu'un domaine soit considéré « populaire ». */
const POPULAR_MAX_RANK = 100_000;
/**
 * Indices qui disqualifient un domaine populaire : uniquement les procédés d'attaque sans
 * usage légitime (lettres trompeuses, domaine officiel recopié en sous-domaine). Une simple
 * ressemblance de nom (creditoagricola.pt, impots.bj) est fréquente chez des sites légitimes
 * populaires : ceux-là restent populaires, et leurs indices sont seulement atténués.
 */
const IMPERSONATION = new Set(['brand_in_subdomain', 'homograph_skeleton', 'homograph_mixed_script']);

const args = process.argv.slice(2);
const argOf = (name: string, def: string): string => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1]! : def;
};
const OUT = argOf('--out', 'dist-lists');
const CACHE = argOf('--cache', '.work');

const MAX_CACHE_AGE = 24 * 60 * 60 * 1000;

function validateSource(buf: Buffer, file: string): Buffer {
  if (buf.length < 1000) throw new Error('fichier anormalement petit');
  const data = file.endsWith('.gz') ? gunzipSync(buf) : buf;
  const sample = data.subarray(0, 65536).toString('utf8');
  const pattern = file.endsWith('.gz') ? /^https?:\/\/[^,\s]+,\d+/m
    : file === 'pdb-domains.txt' ? /^[a-z0-9_.-]+\.[a-z0-9-]+\r?$/im
    : /^https?:\/\/\S+/m;
  if (/^\s*</.test(sample) || !pattern.test(sample)) throw new Error('format de source inattendu');
  return buf;
}

// Le fournisseur répartit désormais chaque flux dans des fichiers numérotés.
// Figer une même révision pour les deux flux et dédupliquer le manifeste.
let revision: Promise<string> | undefined;
async function githubBytes(url: string): Promise<Buffer> {
  const response = await fetch(url, { signal: AbortSignal.timeout(45000) });
  if (!response.ok) throw new Error(`${url} HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

async function githubFeed(file: string): Promise<Buffer> {
  const repo = 'Phishing-Database/Phishing.Database';
  revision ??= githubBytes(`https://api.github.com/repos/${repo}/commits/master`)
    .then(data => {
      const sha = JSON.parse(data.toString()).sha;
      if (!/^[a-f0-9]{40}$/.test(sha)) throw new Error('Révision GitHub invalide');
      return sha;
    }).catch(error => { revision = undefined; throw error; });
  const sha = await revision;
  const base = file === 'pdb-links.txt' ? 'phishing-links-ACTIVE' : 'phishing-domains-ACTIVE';
  const root = `https://raw.githubusercontent.com/${repo}/${sha}/${base}/`;
  const manifest = await githubBytes(root + base + '.manifest.txt');
  const names = [...new Set(manifest.toString().trim().split(/\s+/))];
  if (!names.length || names.length > 50 || names.some((n, i) => n !== base + (i + 1) + '.txt')) {
    throw new Error('Manifeste incomplet ou inattendu : ' + base);
  }
  const chunks: Buffer[] = [];
  for (const name of names) {
    const part = await githubBytes(root + name);
    if (!part.length || /^\s*</.test(part.subarray(0, 100).toString())) throw new Error('Fragment invalide : ' + name);
    chunks.push(part, Buffer.from('\n'));
  }
  console.log(`${base} : ${names.length} fragment(s), révision ${sha}`);
  return Buffer.concat(chunks);
}

async function fetchCached(url: string, file: string): Promise<Buffer> {
  const path = join(CACHE, file);
  if (process.env.GW_OFFLINE === '1') return validateSource(readFileSync(path), file);

  const source = new URL(url);
  const pdb = source.hostname === 'phish.co.za';
  // Dernier essai via l'API GitHub, même dépôt, même branche et même fichier.
  const [, owner, repo, ref, ...parts] = source.pathname.split('/');
  const api = `https://api.github.com/repos/${owner}/${repo}/contents/${parts.join('/')}?ref=${ref}`;
  const errors: string[] = [];
  for (const [i, endpoint] of [url, url, pdb ? url : api].entries()) {
    if (i) await new Promise(resolve => setTimeout(resolve, 2000 * i));
    try {
      let buf: Buffer;
      if (pdb && i < 2) {
        buf = validateSource(await githubFeed(file), file);
      } else {
        const res = await fetch(endpoint, {
          signal: AbortSignal.timeout(45000),
          headers: { Accept: endpoint === api ? 'application/vnd.github.raw+json' : '*/*' },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        buf = validateSource(Buffer.from(await res.arrayBuffer()), file);
        if (pdb) {
          const name = source.pathname.split('/').pop()!;
          const checksum = await fetch('https://raw.githubusercontent.com/Phishing-Database/checksums/master/' + name + '.sha256', {
            signal: AbortSignal.timeout(15000),
          });
          if (!checksum.ok) throw new Error('Empreinte HTTP ' + checksum.status);
          const expected = (await checksum.text()).trim().split(/\s+/)[0];
          if (createHash('sha256').update(buf).digest('hex') !== expected) {
            throw new Error('Empreinte SHA-256 différente de celle du fournisseur');
          }
          console.log(name + ' : SHA-256 conforme');
        }
      }
      mkdirSync(CACHE, { recursive: true });
      writeFileSync(path, buf);
      return buf;
    } catch (err) {
      const cause = err instanceof Error && err.cause ? ' ' + String(err.cause) : '';
      errors.push(`${pdb && i < 2 ? 'GitHub fragments' : endpoint} : ${String(err)}${cause}`);
      console.warn(`! ${file} essai ${i + 1}/3 : ${errors[i]}`);
    }
  }
  if (existsSync(path)) {
    const age = Date.now() - statSync(path).mtimeMs;
    if (age >= 0 && age < MAX_CACHE_AGE) {
      const buf = validateSource(readFileSync(path), file);
      console.warn(`::warning::${file} : cache de ${Math.floor(age / 60000)} minutes utilisé`);
      return buf;
    }
  }
  throw new Error(`${file} : aucun cache valide de moins de 24 h. ${errors.join(' | ')}`);
}

const clean = (s: string): string => s.trim().toLowerCase().replace(/^www\./, '').replace(/\.$/, '');

export interface BuildStats {
  popular: number;
  popularExcludedImpersonation: string[];
  dangerousDomains: number;
  droppedPopular: number;
  droppedOfficial: number;
  dangerousUrls: number;
}

export function buildFromRaw(pdbDomains: string, pdbLinks: string, cruxCsv: string): { sets: Record<string, CompactSet>; stats: BuildStats; popularSet: Set<string>; dangerousHosts: Set<string> } {
  // 1. Domaines populaires (registrables), hors plateformes à contenu utilisateur et hors imitations.
  const popularSet = new Set<string>();
  const excluded: string[] = [];
  for (const line of cruxCsv.split('\n').slice(1)) {
    const [origin, rank] = line.split(',');
    if (!origin || Number(rank) > POPULAR_MAX_RANK) continue;
    const host = clean(origin.replace(/^https?:\/\//, ''));
    const reg = registrableDomain(host);
    if (popularSet.has(reg) || userContentPlatformOf(host, reg)) continue;
    const p = parseUrl(`https://${reg}`);
    if (!p) continue;
    if (urlSignals(p, {}).some((s) => IMPERSONATION.has(s.id))) {
      excluded.push(reg);
      continue;
    }
    popularSet.add(reg);
  }

  // 2. Domaines dangereux : on retire les sites officiels et les sites populaires (sauf sous-domaines de plateformes).
  const dangerous = new Set<string>();
  let droppedPopular = 0;
  let droppedOfficial = 0;
  for (const raw of pdbDomains.split('\n')) {
    const host = clean(raw);
    if (!host || host.startsWith('#') || !host.includes('.')) continue;
    const p = parseUrl(`https://${host}`);
    if (!p || p.isLocal) continue;
    if (isOfficial(p)) {
      droppedOfficial++;
      continue;
    }
    const platform = userContentPlatformOf(p.host, p.domain);
    if (popularSet.has(p.domain) && !platform) {
      droppedPopular++;
      continue;
    }
    if (platform && p.host === platform) continue; // jamais la racine d'une plateforme
    dangerous.add(p.host);
  }

  // 3. Adresses dangereuses : uniquement sur les sites populaires ou les racines de plateformes,
  //    là où l'on ne peut pas bloquer tout le domaine.
  const urls = new Set<string>();
  for (const raw of pdbLinks.split('\n')) {
    const line = raw.trim();
    if (!line.startsWith('http')) continue;
    const p = parseUrl(line);
    if (!p || p.isLocal) continue;
    const platform = userContentPlatformOf(p.host, p.domain);
    const shared = popularSet.has(p.domain) || (platform !== null && p.host === platform) || isOfficial(p);
    if (!shared) continue;
    const key = normalizeUrlKey(p.host, new URL(p.href).pathname);
    if (key.split('/').length < 2 || key.endsWith('/')) continue;
    urls.add(key);
  }

  return {
    sets: {
      'dangerous-domains': CompactSet.fromEntries(ListKind.DangerousDomains, dangerous),
      'dangerous-urls': CompactSet.fromEntries(ListKind.DangerousUrls, urls),
      'popular-domains': CompactSet.fromEntries(ListKind.PopularDomains, popularSet),
    },
    stats: {
      popular: popularSet.size,
      popularExcludedImpersonation: [...new Set(excluded)],
      dangerousDomains: dangerous.size,
      droppedPopular,
      droppedOfficial,
      dangerousUrls: urls.size,
    },
    popularSet,
    dangerousHosts: dangerous,
  };
}

async function main(): Promise<void> {
  const [d, l, c, ph] = await Promise.all([
    fetchCached(SOURCES.pdbDomains, 'pdb-domains.txt'),
    fetchCached(SOURCES.pdbLinks, 'pdb-links.txt'),
    fetchCached(SOURCES.crux, 'crux.csv.gz'),
    // Source complémentaire : son absence ne bloque pas la construction.
    fetchCached(SOURCES.phishunt, 'phishunt.txt').catch((err: unknown) => {
      console.warn(`! phishunt indisponible : ${String(err)}`);
      return Buffer.from('');
    }),
  ]);
  const fresh = ph.toString('utf8').split('\n').map((x) => x.trim()).filter((x) => x.startsWith('http'));
  const freshHosts = fresh.map((u) => { try { return new URL(u).hostname; } catch { return ''; } }).filter(Boolean);
  console.log(`phishunt : ${fresh.length} adresses récentes`);
  let { sets, stats } = buildFromRaw(
    `${d.toString('utf8')}\n${freshHosts.join('\n')}`,
    `${l.toString('utf8')}\n${fresh.join('\n')}`,
    gunzipSync(c).toString('utf8'),
  );
  // Migration du 21/12/2026 : la nouvelle liste active ne couvre qu'une
  // fraction des 4 583 URL précédentes. Compléter uniquement les URL, sans
  // toucher aux domaines ni au seuil du garde-fou, jusqu'au retour du volume.
  if (stats.dangerousUrls < 4583 / 2 && process.env.GW_OFFLINE !== '1') {
    const baseline = await fetchCached(
      'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/e4ed77ad6d5f9ff6039cc957ca50cc636ad2c44d/phishing-links-ACTIVE.txt',
      'pdb-links-20261221.txt',
    );
    const blob = createHash('sha1').update('blob ' + baseline.length + '\0').update(baseline).digest('hex');
    if (blob !== '89ef8587a7678e51ec591a12b23b247b02601dec') throw new Error('Base historique inattendue');
    console.warn(`::warning::${stats.dangerousUrls} URL actuelles : complément historique du 21/12/2026 utilisé`);
    ({ sets, stats } = buildFromRaw(
      `${d.toString('utf8')}\n${freshHosts.join('\n')}`,
      `${l.toString('utf8')}\n${fresh.join('\n')}\n${baseline.toString('utf8')}`,
      gunzipSync(c).toString('utf8'),
    ));
  }
  mkdirSync(OUT, { recursive: true });
  const key = process.env.GW_LIST_SIGNING_KEY
    ? createPrivateKey({ key: Buffer.from(process.env.GW_LIST_SIGNING_KEY, 'base64'), format: 'der', type: 'pkcs8' })
    : null;
  const manifest: Record<string, unknown> = { version: 1, createdAt: new Date().toISOString(), signed: key !== null, files: {} };
  for (const [name, set] of Object.entries(sets)) {
    const bytes = set.serialize();
    writeFileSync(join(OUT, `${name}.gwl`), bytes);
    if (key) writeFileSync(join(OUT, `${name}.gwl.sig`), sign(null, bytes, key));
    (manifest.files as Record<string, unknown>)[name] = {
      entries: set.size,
      bytes: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    };
  }
  writeFileSync(join(OUT, 'manifest.json'), JSON.stringify(manifest, null, 2));
  console.log(JSON.stringify({ ...stats, popularExcludedImpersonation: stats.popularExcludedImpersonation.slice(0, 50) }, null, 2));
  if (!key) console.warn('! GW_LIST_SIGNING_KEY absente : listes NON signées (développement uniquement).');
}

// Lancé directement (et non importé) : comparaison portable, y compris sous Windows (D:\...).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err: unknown) => {
    console.error(err);
    process.exit(1);
  });
}
