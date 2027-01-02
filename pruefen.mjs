// Auktionshaus 1.3.0: vergleicht die eigenen Auktionen mit Blizzards Daten.
// Läuft bei GitHub. Alle gespeicherten Daten sind mit dem Passwort verschlüsselt.
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

const GEBUEHR = 0.05;
const RUNDEN = 310000;
const MINUTE = 60000;
const PUFFER = 20 * MINUTE;       // so viel jünger muss Blizzards Stand sein
const GENAU = 90 * MINUTE;        // größere Lücke: Verkaufszeit nur "höchstens"
const VERLAUF_TAGE = 90;
const VERLAUF_MAX = 400;
const PREIS_STUNDEN = 72;         // so lange bleibt jeder Stundenwert
const PREIS_TAGE = 366;           // so lange bleibt der Durchschnitt je Tag
const PREIS_VERGESSEN = 90;       // Tage ohne eigene Auktion, dann fällt das Item weg
const PREIS_ANTEIL = 0.05;        // Stapelware: Durchschnitt der günstigsten 5 %
const REGION = { 1: 'us', 2: 'kr', 3: 'eu', 4: 'tw' };

export const STANDARD = { verkauft: true, unterboten: true, ruhe: false, von: 22, bis: 7 };

// ------------------------------------------------------------ Verschlüsselung
const abgeleitet = new Map();
function schluessel(passwort, salz) {
  const k = passwort + '|' + salz.toString('base64');
  if (!abgeleitet.has(k)) abgeleitet.set(k, crypto.pbkdf2Sync(Buffer.from(passwort, 'utf8'), salz, RUNDEN, 64, 'sha256'));
  return abgeleitet.get(k);
}

export function verschluesseln(objekt, passwort, altesSalz) {
  const salz = altesSalz ? Buffer.from(altesSalz, 'base64') : crypto.randomBytes(16);
  const k = schluessel(passwort, salz);
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', k.subarray(0, 32), iv);
  const d = Buffer.concat([c.update(zlib.gzipSync(Buffer.from(JSON.stringify(objekt), 'utf8'))), c.final()]);
  const m = crypto.createHmac('sha256', k.subarray(32)).update(iv).update(d).digest();
  return { v: 1, s: salz.toString('base64'), iv: iv.toString('base64'), d: d.toString('base64'), m: m.toString('base64') };
}

export function entschluesseln(paket, passwort) {
  const b = (x) => Buffer.from(x, 'base64');
  const k = schluessel(passwort, b(paket.s));
  const m = crypto.createHmac('sha256', k.subarray(32)).update(b(paket.iv)).update(b(paket.d)).digest();
  const erwartet = b(paket.m);
  if (erwartet.length !== m.length || !crypto.timingSafeEqual(m, erwartet)) throw new Error('PASSWORT_FALSCH');
  const c = crypto.createDecipheriv('aes-256-cbc', k.subarray(0, 32), b(paket.iv));
  return JSON.parse(zlib.gunzipSync(Buffer.concat([c.update(b(paket.d)), c.final()])).toString('utf8'));
}

// ------------------------------------------------------------ Auswertung
export function leererStand() {
  return { v: 2, blizzard: {}, lauf: 0, eingang: 0, chars: {}, auktionen: [], verlauf: [], items: {}, archiv: {}, nr: 0, gemeldet: {}, wartend: [], realms: {}, test: 0, hinweis: '' };
}

function eintragen(z, a, menge, art, zeit, sicher) {
  const e = { id: a.id, n: a.n, q: menge, p: a.p, t: zeit, art, ok: !!sicher };
  // st: eingestellt um. h: Verkauf lag irgendwann in einer größeren Lücke
  if (a.st && a.st < zeit) {
    e.st = a.st;
    if (zeit - Math.max(a.a || 0, a.st) > GENAU) e.h = 1;
  }
  z.nr = (z.nr || 0) + 1;
  e.u = z.nr; // feste Nummer, damit Markierungen am richtigen Eintrag bleiben
  z.verlauf.push(e);
  return e;
}

// Auktion ist ganz weg: abgelaufen, wenn die Restzeit bis dahin um war, sonst verkauft.
// War sie bei Blizzard schon vorher unsichtbar, bleibt das Ergebnis offen.
// ganz: zählt erst als verdient, wenn das Spiel es bestätigt (imSpiel)
function verschwunden(z, a, zeit, imSpiel) {
  const um = a.e ? a.e <= zeit + 5 * MINUTE : a.tl === 'SHORT';
  const art = !um ? 'verkauft' : a.unsicht ? 'beendet' : 'abgelaufen';
  const e = eintragen(z, a, a.q, art, zeit, imSpiel && art === 'verkauft');
  e.ganz = 1;
  e.auk = { ...a };
  return e;
}

// Blizzard lässt angebrochene Stapelware teils aus den Daten weg, obwohl sie im
// Spiel weiterläuft. Bei solchen Auktionen heißt "fehlt" also nicht "verkauft".
function unzuverlaessig(z, a) {
  return a.falsch || a.q < a.q0 || z.verlauf.some((v) => v.id === a.id && v.art === 'verkauft' && !v.ganz);
}

// Einträge aus älteren Versionen: komplett verschwundene kennzeichnen
export function umstellen(z) {
  for (const v of z.verlauf) if (!v.u) { z.nr = (z.nr || 0) + 1; v.u = z.nr; }
  if (z.v >= 2) return;
  const laufend = new Set(z.auktionen.map((a) => a.id));
  const letzte = new Map();
  for (const v of z.verlauf) letzte.set(v.id, v);
  for (const [id, v] of letzte) if (!laufend.has(id) && !v.ok) v.ganz = 1;
  z.v = 2;
}

// verkauft, nicht oder unklar. Bis 1.2.0 hießen sie stimmt, falsch und komisch.
function marke(v, w) {
  if (w === 'stimmt') return v.art === 'abgelaufen' ? 'nicht' : 'verkauft';
  if (w === 'falsch') return v.art === 'abgelaufen' ? 'unklar' : 'nicht';
  return w === 'komisch' ? 'unklar' : w || '';
}
// Zählt der Eintrag als verdient? Die eigene Markierung geht vor.
// Dieselbe Regel steht in index.html (zaehlt).
export function zaehlt(v, mark) {
  const m = marke(v, mark);
  if (m) return m === 'verkauft';
  return v.art === 'verkauft' && (v.ok || !v.ganz);
}
const TAG = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Berlin' }); // 2026-12-31

function zurueckholbar(z, jetzt) {
  return z.verlauf.filter((v) => v.ganz && v.auk && !v.ok && (!v.auk.e || v.auk.e > jetzt));
}

export function eingangVerarbeiten(z, ein) {
  for (const [name, [text, qualitaet, stufe]] of Object.entries(ein.n || {})) {
    z.items[name] = { ...(z.items[name] || {}), name: text, sel: qualitaet, stufe };
  }
  const abgebrochen = new Map((ein.x || []).map(([id, t]) => [id, t * 1000]));

  for (const c of ein.c || []) {
    const t = c.t * 1000;
    const alt = z.chars[c.k];
    if (alt && t <= alt.t) continue;
    z.chars[c.k] = { t, r: c.r, g: REGION[c.g] || 'eu' };
    const da = new Set();
    const zuletzt = new Map(z.auktionen.map((a) => [a.id, a.a])); // vor diesem Besuch gesehen

    for (const [id, item, q, status, p, ende, ware, lvl, n, start] of c.l) {
      if (status === 1) continue;
      da.add(id);
      const a = z.auktionen.find((x) => x.id === id);
      if (a) {
        if (start && !a.st) a.st = start * 1000;
        if (t > a.a) {
          if (q < a.q) eintragen(z, a, a.q - q, 'verkauft', t, true);
          a.q = q;
          a.a = t;
          delete a.fehlt;
          if (ende) a.e = ende * 1000;
        }
      } else {
        // Fehlalarm: galt als weg, steht im Spiel aber noch drin
        const weg = z.verlauf.findLastIndex((v) => v.id === id && v.ganz && v.t < t);
        const [alarm] = weg >= 0 ? z.verlauf.splice(weg, 1) : [];
        const alt = alarm?.auk || {};
        if (alarm && alarm.q > q) eintragen(z, { id, n, p, a: alt.a, st: alt.st || (start || 0) * 1000 }, alarm.q - q, 'verkauft', t, true);
        z.auktionen.push({ ...alt, ...(alarm ? { falsch: 1, unsicht: 0, fehlt: 0 } : {}), id, item, n, q, q0: alt.q0 || alarm?.q || q, p, c: c.k, e: ende ? ende * 1000 : 0, a: t, w: ware, lvl, neu: true, ...(start ? { st: start * 1000 } : {}) });
      }
    }

    // Im Spiel als verkauft angezeigt: bestätigen oder nachtragen.
    // Eine Auktion kann mehrmals vorkommen, einmal je Käufer.
    const verkauft = new Map();
    for (const e of c.l) if (e[3] === 1) verkauft.set(e[0], [...(verkauft.get(e[0]) || []), e]);
    for (const [id, teile] of verkauft) {
      let offen = teile.reduce((s, e) => s + e[2], 0);
      const bekannt = z.verlauf.filter((v) => v.id === id);
      for (const v of bekannt.filter((x) => x.art === 'verkauft')) {
        if (v.q <= offen) v.ok = true;
        offen = Math.max(0, offen - v.q);
      }
      for (const v of bekannt.filter((x) => x.art !== 'verkauft')) {
        if (v.q > offen) {
          if (v.art === 'beendet') v.q -= offen; // nur ein Teil davon wurde verkauft
          continue;
        }
        v.art = 'verkauft';
        v.ok = true;
        offen -= v.q;
      }
      const a = z.auktionen.find((x) => x.id === id);
      let nachgetragen = 0;
      for (const [, item, q, , p, , ware, lvl, n, start] of [...teile].reverse()) {
        const menge = Math.min(q, offen);
        if (menge <= 0) break;
        const basis = a || { id, item, n, p, w: ware, lvl };
        eintragen(z, { ...basis, st: basis.st || (start || 0) * 1000, a: zuletzt.get(id) || 0 }, menge, 'verkauft', t, true);
        offen -= menge;
        nachgetragen += menge;
      }
      // Bleibt ein Rest, entscheidet der nächste Schritt, was damit passiert ist
      if (a && !da.has(id)) {
        a.q -= nachgetragen;
        if (a.q <= 0) z.auktionen = z.auktionen.filter((x) => x !== a);
      }
    }

    // Nicht mehr in der vollständigen Liste: weg
    if (c.voll) {
      z.auktionen = z.auktionen.filter((a) => {
        if (a.c !== c.k || da.has(a.id) || a.a >= t) return true;
        if (!abgebrochen.has(a.id)) verschwunden(z, a, t, true);
        return false;
      });
      // Vermutete Verkäufe, die auch im Spiel vor Ablauf weg sind: bestätigt
      for (const v of z.verlauf) {
        if (v.ganz && !v.ok && v.art === 'verkauft' && v.auk?.c === c.k && t >= v.t && !da.has(v.id) && !abgebrochen.has(v.id) && v.auk.e > t) v.ok = true;
      }
    }
  }

  // Abbrüche sind keine Verkäufe
  for (const [id, t] of abgebrochen) {
    z.auktionen = z.auktionen.filter((a) => a.id !== id || a.a > t);
    z.verlauf = z.verlauf.filter((v) => v.id !== id || (v.ok && !(v.ganz && v.t >= t)));
  }
  z.eingang = ein.z;
}

function einzelKennung(e) {
  const i = e.item;
  const bonus = [...(i.bonus_lists || [])].sort((x, y) => x - y).join('.');
  return [i.id, bonus, i.pet_species_id || 0, i.pet_quality_id ?? ''].join(':');
}

// liste: Blizzards Auktionen, S: deren Stand, passt: welche eigenen Auktionen dazugehören
export function listeVerarbeiten(z, liste, S, passt, ware) {
  // Als weg gemeldete Auktionen, die wieder auftauchen, laufen weiter
  const zurueck = new Map(zurueckholbar(z, S).filter((v) => passt(v.auk) && S > v.auk.a).map((v) => [v.id, v]));
  if (zurueck.size) {
    for (const e of liste) {
      const v = zurueck.get(e.id);
      if (!v) continue;
      zurueck.delete(e.id);
      z.verlauf = z.verlauf.filter((x) => x !== v);
      z.auktionen.push({ ...v.auk, falsch: 1 });
    }
  }
  const eigene = z.auktionen.filter(passt);
  if (!eigene.length) return [];
  const ids = new Set(z.auktionen.map((a) => a.id));
  const gefunden = new Map();
  for (const e of liste) if (ids.has(e.id)) gefunden.set(e.id, e);
  const neu = [];

  for (const a of eigene) {
    const e = gefunden.get(a.id);
    if (e) {
      a.w = ware ? 1 : 2;
      delete a.fehlt;
      delete a.unsicht;
      const preis = ware ? e.unit_price : e.buyout;
      if (preis) a.p = preis;
      a.kennung = ware ? String(e.item.id) : einzelKennung(e);
      if (S > a.a) {
        if (e.quantity < a.q) neu.push(eintragen(z, a, a.q - e.quantity, 'verkauft', S, false));
        a.q = e.quantity;
        a.tl = e.time_left;
        a.a = S;
      }
    } else if (a.w && S > a.a + PUFFER) {
      const um = a.e ? a.e <= S + 5 * MINUTE : a.tl === 'SHORT';
      if (unzuverlaessig(z, a)) a.unsicht = a.unsicht || S;
      else if (!a.fehlt) a.fehlt = S;
      // Ablauf sofort, Verkauf erst, wenn sie in zwei Listen hintereinander fehlt
      if (um || (!a.unsicht && S > a.fehlt)) {
        neu.push(verschwunden(z, a, a.unsicht ? S : a.fehlt));
        a.weg = true;
      }
    }
  }
  z.auktionen = z.auktionen.filter((a) => !a.weg);

  // Billigster Preis der anderen
  const billigste = new Map();
  for (const a of eigene) if (a.kennung && !a.weg) billigste.set(a.kennung, 0);
  for (const e of liste) {
    if (ids.has(e.id)) continue;
    const k = ware ? String(e.item.id) : einzelKennung(e);
    if (!billigste.has(k)) continue;
    const p = ware ? e.unit_price : e.buyout;
    if (p && (!billigste.get(k) || p < billigste.get(k))) billigste.set(k, p);
  }
  for (const a of eigene) if (billigste.has(a.kennung)) a.u = billigste.get(a.kennung);
  return neu;
}

// ------------------------------------------------------------ Preisverlauf
// preise.json:    l[Liste|Item] = { n, w, z: zuletzt selbst eingestellt, st: [[Zeit, Preis, Menge]] }
// preistage.json: l[Liste|Item] = { tg: { Tag: [Preis, Menge, Stunden] }, uh: 24x [Summe, Anzahl] }
// uh: Preis der Stunde geteilt durch den Durchschnitt ihres Tages
export function marktpreis(angebote, ware) {
  const l = angebote.map((e) => [ware ? e.unit_price : e.buyout, e.quantity || 1]).filter(([p]) => p > 0).sort((a, b) => a[0] - b[0]);
  const menge = l.reduce((s, [, q]) => s + q, 0);
  if (!menge) return [0, 0];
  if (!ware) return [l[0][0], menge];
  const ziel = Math.ceil(menge * PREIS_ANTEIL);
  let rest = ziel, summe = 0;
  for (const [p, q] of l) {
    const k = Math.min(q, rest);
    summe += k * p;
    rest -= k;
    if (!rest) break;
  }
  return [Math.round(summe / ziel), menge];
}

export function preiseMerken(pr, z, quelle, liste, S, passt, ware, jetzt) {
  for (const a of z.auktionen.filter(passt)) {
    const k = a.kennung || (ware && a.w === 1 ? String(a.item) : '');
    if (!k) continue;
    const e = (pr.l[`${quelle}|${k}`] ||= { n: a.n, w: ware ? 1 : 2, st: [] });
    e.n = a.n;
    e.z = jetzt;
  }
  // Schon verkaufte Stapelware aus dem Verlauf gehört auch dazu
  const frueher = new Map();
  if (ware) for (const v of z.verlauf) { const id = /^i(\d+)/.exec(v.n)?.[1]; if (id && jetzt - v.t < PREIS_VERGESSEN * 86400000) frueher.set(id, v); }
  const angebote = new Map();
  for (const k of Object.keys(pr.l)) if (k.startsWith(quelle + '|')) angebote.set(k, []);
  for (const e of liste) {
    const id = ware ? String(e.item.id) : einzelKennung(e), k = `${quelle}|${id}`;
    if (!angebote.has(k)) {
      const v = frueher.get(id);
      if (!v) continue;
      pr.l[k] = { n: v.n, w: 1, z: v.t, st: [] };
      angebote.set(k, []);
    }
    angebote.get(k).push(e);
  }
  for (const [k, l] of angebote) {
    const e = pr.l[k];
    if (e.st.length && e.st.at(-1)[0] >= S) continue;
    e.st.push([S, ...marktpreis(l, ware)]);
  }
}

const STUNDE = new Intl.DateTimeFormat('de-DE', { hour: 'numeric', hourCycle: 'h23', timeZone: 'Europe/Berlin' });
const stundeVon = (t) => Number(STUNDE.format(t).replace(/\D/g, ''));

// Abgeschlossene Tage zusammenfassen, dann alte Stundenwerte wegwerfen.
// Ergebnis: true, wenn sich die Tageswerte geändert haben
export function preiseAufraeumen(pr, pt, jetzt) {
  const heute = TAG.format(jetzt);
  let neu = false;
  for (const [k, e] of Object.entries(pr.l)) {
    if (jetzt - e.z > PREIS_VERGESSEN * 86400000) { delete pr.l[k]; continue; }
    const tage = new Map();
    for (const x of e.st) {
      const tag = TAG.format(x[0]);
      if (tag < heute && x[1]) tage.set(tag, [...(tage.get(tag) || []), x]);
    }
    for (const [tag, xs] of tage) {
      const d = (pt.l[k] ||= { tg: {}, uh: [...Array(24)].map(() => [0, 0]) });
      if (d.tg[tag]) continue;
      const schnitt = xs.reduce((s, x) => s + x[1], 0) / xs.length;
      d.tg[tag] = [Math.round(schnitt), Math.round(xs.reduce((s, x) => s + x[2], 0) / xs.length), xs.length];
      // Uhrzeiten nur vergleichen, wenn der Tag gut abgedeckt ist
      if (xs.length >= 12) for (const x of xs) { const u = d.uh[stundeVon(x[0])]; u[0] = Math.round((u[0] + x[1] / schnitt) * 10000) / 10000; u[1]++; }
      neu = true;
    }
    e.st = e.st.filter((x) => jetzt - x[0] <= PREIS_STUNDEN * 3600000);
  }
  for (const k of Object.keys(pt.l)) if (!pr.l[k]) { delete pt.l[k]; neu = true; }
  if (neu) tageKuerzen(pt, jetzt, PREIS_TAGE);
  return neu;
}
function tageKuerzen(pt, jetzt, tage) {
  const ab = TAG.format(jetzt - tage * 86400000);
  for (const d of Object.values(pt.l)) for (const t of Object.keys(d.tg)) if (t < ab) delete d.tg[t];
}

// Pro Item nur einmal melden, bis man wieder der Billigste ist
export function unterbotenPruefen(z) {
  const gruppen = new Map();
  for (const a of z.auktionen) {
    if (!a.kennung) continue;
    const g = gruppen.get(a.kennung) || { n: a.n, p: Infinity, u: a.u || 0, alt: false };
    g.p = Math.min(g.p, a.p);
    if (!a.neu) g.alt = true;
    gruppen.set(a.kennung, g);
  }
  const melden = [];
  const merken = {};
  for (const [k, g] of gruppen) {
    if (!g.u || g.u >= g.p) continue;
    merken[k] = 1;
    // Schon beim Einstellen teurer als andere: keine Meldung
    if (!z.gemeldet[k] && g.alt) melden.push(g);
  }
  z.gemeldet = merken;
  for (const a of z.auktionen) if (a.kennung) delete a.neu;
  return melden;
}

export function aufraeumen(z, jetzt, marken = {}, preisItems = []) {
  for (const v of z.verlauf) if (v.auk && (v.ok || jetzt - v.t > 3 * 86400000)) delete v.auk;
  const alle = z.verlauf.sort((a, b) => a.t - b.t);
  z.verlauf = alle.filter((v) => jetzt - v.t < VERLAUF_TAGE * 86400000).slice(-VERLAUF_MAX);
  // Was hier herausfällt, bleibt als Tagessumme für den Zeitstrahl erhalten
  const bleibt = new Set(z.verlauf);
  z.archiv ||= {};
  for (const v of alle) {
    if (bleibt.has(v) || !zaehlt(v, marken[v.u]?.w)) continue;
    const tag = TAG.format(v.t);
    z.archiv[tag] = Math.round((z.archiv[tag] || 0) + v.q * v.p * (1 - GEBUEHR));
  }
  const benutzt = new Set([...z.auktionen, ...z.verlauf, ...preisItems].map((x) => x.n));
  for (const k of Object.keys(z.items)) if (!benutzt.has(k)) delete z.items[k];
}

// ------------------------------------------------------------ Mitteilungen
export function gold(kupfer) {
  const g = kupfer / 10000;
  return g.toLocaleString('de-DE', g >= 100 ? { maximumFractionDigits: 0 } : { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ' g';
}

export function istRuhe(e, jetzt) {
  if (!e.ruhe || e.von === e.bis) return false;
  const h = Number(new Intl.DateTimeFormat('de-DE', { hour: 'numeric', hourCycle: 'h23', timeZone: 'Europe/Berlin' }).format(jetzt).replace(/\D/g, ''));
  return e.von < e.bis ? h >= e.von && h < e.bis : h >= e.von || h < e.bis;
}

export function mitteilungen(z, e, verkaeufe, unterboten) {
  const name = (n) => z.items[n]?.name || 'Item';
  const liste = [];
  const v = verkaeufe.filter((x) => x.art === 'verkauft' && !x.ganz);
  const w = verkaeufe.filter((x) => x.art === 'verkauft' && x.ganz);
  if (e.verkauft && v.length) {
    const summe = v.reduce((s, x) => s + x.q * x.p, 0) * (1 - GEBUEHR);
    const zeilen = new Map();
    for (const x of v) zeilen.set(x.n, (zeilen.get(x.n) || 0) + x.q);
    const text = [...zeilen].slice(0, 4).map(([n, q]) => `${q.toLocaleString('de-DE')}x ${name(n)}`);
    if (zeilen.size > 4) text.push(`und ${zeilen.size - 4} weitere`);
    liste.push({ titel: `Verkauft: ${gold(summe)}`, text: text.join('\n') });
  }
  if (e.verkauft && w.length) {
    const text = w.slice(0, 4).map((x) => `${x.q.toLocaleString('de-DE')}x ${name(x.n)}`);
    if (w.length > 4) text.push(`und ${w.length - 4} weitere`);
    liste.push({ titel: 'Wahrscheinlich verkauft', text: text.join('\n') });
  }
  if (e.unterboten && unterboten.length) {
    const text = unterboten.slice(0, 4).map((g) => `${name(g.n)}: ${gold(g.u)} statt ${gold(g.p)}`);
    if (unterboten.length > 4) text.push(`und ${unterboten.length - 4} weitere`);
    liste.push({ titel: 'Unterboten', text: text.join('\n') });
  }
  return liste;
}

const b64u = (x) => Buffer.from(x).toString('base64url');

// Web Push nach RFC 8291 und 8292
export function pushAnfrage(abo, vapid, inhalt, absender, jetzt = Date.now()) {
  const ihr = Buffer.from(abo.keys.p256dh, 'base64url');
  const auth = Buffer.from(abo.keys.auth, 'base64url');
  const ich = crypto.createECDH('prime256v1');
  const meinOeffentlich = ich.generateKeys();
  const geheim = ich.computeSecret(ihr);
  const salz = crypto.randomBytes(16);
  const hkdf = (ikm, s, info, n) => Buffer.from(crypto.hkdfSync('sha256', ikm, s, info, n));
  const ikm = hkdf(geheim, auth, Buffer.concat([Buffer.from('WebPush: info\0'), ihr, meinOeffentlich]), 32);
  const cek = hkdf(ikm, salz, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hkdf(ikm, salz, Buffer.from('Content-Encoding: nonce\0'), 12);
  const c = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const daten = Buffer.concat([c.update(Buffer.concat([Buffer.from(JSON.stringify(inhalt)), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const groesse = Buffer.alloc(4);
  groesse.writeUInt32BE(4096);
  const body = Buffer.concat([salz, groesse, Buffer.from([meinOeffentlich.length]), meinOeffentlich, daten]);

  const kopf = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const last = b64u(JSON.stringify({ aud: new URL(abo.endpoint).origin, exp: Math.floor(jetzt / 1000) + 12 * 3600, sub: absender }));
  const key = crypto.createPrivateKey({ key: vapid.jwk, format: 'jwk' });
  const sig = crypto.sign('sha256', Buffer.from(`${kopf}.${last}`), { key, dsaEncoding: 'ieee-p1363' });
  return {
    body,
    headers: {
      Authorization: `vapid t=${kopf}.${last}.${b64u(sig)}, k=${vapid.oeffentlich}`,
      'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '43200', Urgency: 'normal',
    },
  };
}

// ------------------------------------------------------------ GitHub und Blizzard
export function umgebung(env, holen = fetch) {
  const [besitzer] = env.GITHUB_REPOSITORY.split('/');
  const api = `https://api.github.com/repos/${env.GITHUB_REPOSITORY}`;
  const kopf = { Authorization: `Bearer ${env.GITHUB_TOKEN}`, Accept: 'application/vnd.github+json', 'User-Agent': besitzer, 'X-GitHub-Api-Version': '2022-11-28' };

  async function gh(pfad, opt = {}) {
    const r = await holen(api + pfad, { ...opt, headers: { ...kopf, ...(opt.headers || {}) } });
    if (r.status === 404) return null;
    if (!r.ok) throw Object.assign(new Error(`GitHub ${r.status} bei ${pfad}`), { status: r.status });
    return r.status === 204 ? {} : r.json();
  }

  let zugang;
  async function blizzard(region, pfad, art = 'dynamic') {
    if (!zugang) {
      const r = await holen('https://oauth.battle.net/token', {
        method: 'POST', body: 'grant_type=client_credentials',
        headers: { Authorization: 'Basic ' + Buffer.from(`${env.BLIZZARD_ID}:${env.BLIZZARD_SECRET}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      if (!r.ok) throw new Error('Anmeldung bei Blizzard fehlgeschlagen. Stimmen BLIZZARD_ID und BLIZZARD_SECRET?');
      zugang = (await r.json()).access_token;
    }
    const url = `https://${region}.api.blizzard.com${pfad}${pfad.includes('?') ? '&' : '?'}namespace=${art}-${region}&locale=de_DE`;
    const r = await holen(url, { headers: { Authorization: `Bearer ${zugang}` } });
    if (!r.ok) throw Object.assign(new Error(`Blizzard ${r.status} bei ${pfad}`), { status: r.status });
    return r;
  }

  return {
    blizzard, holen,
    async zweigSichern() {
      if (await gh('/git/ref/heads/daten')) return;
      const h = await gh(`/git/ref/heads/${env.HAUPTZWEIG || 'main'}`);
      await gh('/git/refs', { method: 'POST', body: JSON.stringify({ ref: 'refs/heads/daten', sha: h.object.sha }) });
    },
    async lesen(datei) {
      const d = await gh(`/contents/${datei}?ref=daten`);
      return d ? { sha: d.sha, paket: JSON.parse(Buffer.from(d.content, 'base64').toString('utf8')) } : null;
    },
    async schreiben(datei, paket, sha) {
      const opt = {
        method: 'PUT',
        body: JSON.stringify({ message: 'Stand', branch: 'daten', sha, content: Buffer.from(JSON.stringify(paket)).toString('base64') }),
      };
      // 409: Die App hat im selben Moment etwas gespeichert
      for (let versuch = 0; ; versuch++) {
        try { return void await gh(`/contents/${datei}`, opt); } catch (f) {
          if (f.status !== 409 || versuch >= 3) throw f;
          await new Promise((ok) => setTimeout(ok, 1500));
        }
      }
    },
    // Sonst schaltet GitHub geplante Läufe nach 60 ruhigen Tagen ab
    async wachHalten() {
      try { await gh('/actions/workflows/auktionshaus.yml/enable', { method: 'PUT' }); } catch { /* nicht schlimm */ }
    },
  };
}

// ------------------------------------------------------------ Ablauf
export async function lauf(env, u, jetzt = Date.now(), log = console.log) {
  for (const k of ['BLIZZARD_ID', 'BLIZZARD_SECRET', 'PASSWORT']) {
    if (!env[k]) throw new Error(`Bei GitHub fehlt das Secret ${k}.`);
  }
  const pw = env.PASSWORT.trim();
  await u.zweigSichern();
  const alt = await u.lesen('stand.json');
  let z = leererStand();
  if (alt) {
    try {
      z = { ...z, ...entschluesseln(alt.paket, pw) };
    } catch {
      throw new Error('stand.json passt nicht zum Passwort. Altes Passwort wieder eintragen oder den Zweig "daten" löschen.');
    }
  }
  z.hinweis = '';
  umstellen(z);

  let einst = { ...STANDARD };
  const e = await u.lesen('einstellungen.json');
  if (e) {
    try { einst = { ...einst, ...entschluesseln(e.paket, pw) }; } catch { z.hinweis = 'Das Passwort in der App stimmt nicht mit GitHub überein.'; }
  }

  let marken = {};
  const mk = await u.lesen('markierungen.json');
  if (mk) {
    try { marken = entschluesseln(mk.paket, pw).m || {}; } catch { z.hinweis = 'Das Passwort in der App stimmt nicht mit GitHub überein.'; }
  }

  let neuerEingang = false;
  const ein = await u.lesen('eingang.json');
  if (ein) {
    try {
      const d = entschluesseln(ein.paket, pw);
      if (d.z !== z.eingang || (d.c || []).some((c) => !z.chars[c.k] || c.t * 1000 > z.chars[c.k].t)) {
        eingangVerarbeiten(z, d);
        neuerEingang = true;
      }
    } catch (f) {
      if (f.message !== 'PASSWORT_FALSCH') throw f;
      z.hinweis = 'Das Passwort im PC-Programm stimmt nicht mit GitHub überein.';
    }
  }

  // Preisverlauf: Fehler hier dürfen den Rest nicht aufhalten
  const preisdatei = async (name) => {
    const d = await u.lesen(name);
    return { sha: d?.sha, salz: d?.paket.s, neu: !d, inhalt: d ? entschluesseln(d.paket, pw) : { v: 1, l: {} } };
  };
  let P = null, PT = null, preiseNeu = false;
  try { [P, PT] = [await preisdatei('preise.json'), await preisdatei('preistage.json')]; } catch (f) { P = null; log('Preisverlauf nicht lesbar:', f.message); }

  // Blizzards Listen: Stapelware je Region, Einzelstücke je Server
  const verkaeufe = [];
  const quellen = new Map();
  for (const a of [...z.auktionen, ...zurueckholbar(z, jetzt).map((v) => v.auk)]) {
    const c = z.chars[a.c];
    if (a.w !== 2) quellen.set(`ware-${c.g}`, { region: c.g, pfad: '/data/wow/auctions/commodities', ware: true, passt: (x) => x.w !== 2 && z.chars[x.c].g === c.g });
    if (a.w !== 1 && c.r) {
      const k = `${c.g}-${c.r}`;
      if (!z.realms[k]) {
        try {
          const r = await (await u.blizzard(c.g, `/data/wow/search/connected-realm?realms.id=${c.r}`)).json();
          z.realms[k] = r.results?.[0]?.data?.id || c.r;
        } catch (f) { log('Server nicht gefunden:', f.message); continue; }
      }
      const cr = z.realms[k];
      quellen.set(`server-${c.g}-${cr}`, { region: c.g, pfad: `/data/wow/connected-realm/${cr}/auctions`, ware: false, passt: (x) => x.w !== 1 && z.realms[`${z.chars[x.c].g}-${z.chars[x.c].r}`] === cr });
    }
  }
  // Listen, die nur noch für den Preisverlauf gebraucht werden
  if (P) {
    const g = Object.values(z.chars)[0]?.g;
    const namen = new Set(Object.keys(P.inhalt.l).map((k) => k.split('|')[0]));
    if (g && z.verlauf.length) namen.add(`ware-${g}`);
    for (const name of namen) {
      if (quellen.has(name)) continue;
      const [art, region, cr] = name.split('-');
      quellen.set(name, { region, pfad: art === 'ware' ? '/data/wow/auctions/commodities' : `/data/wow/connected-realm/${cr}/auctions`, ware: art === 'ware', passt: () => false });
    }
  }
  for (const [name, q] of quellen) {
    try {
      const r = await u.blizzard(q.region, q.pfad);
      const S = Date.parse(r.headers.get('last-modified')) || jetzt;
      if (S === z.blizzard[name] && !neuerEingang && !P?.neu) {
        await r.body?.cancel();
        log(name, 'unverändert');
        continue;
      }
      const liste = (await r.json()).auctions || [];
      if (!liste.length) { log(name, 'leer, übersprungen'); continue; }
      verkaeufe.push(...listeVerarbeiten(z, liste, S, q.passt, q.ware));
      z.blizzard[name] = S;
      if (P) {
        try { preiseMerken(P.inhalt, z, name, liste, S, q.passt, q.ware, jetzt); preiseNeu = true; } catch (f) { log('Preise:', f.message); }
      }
      log(name, liste.length, 'Auktionen, Stand', new Date(S).toISOString());
    } catch (f) {
      log('Fehler bei', name, f.message);
      z.hinweis ||= 'Blizzard war beim letzten Lauf nicht erreichbar.';
      if (/fehlgeschlagen/.test(f.message)) throw f;
    }
  }
  for (const k of Object.keys(z.blizzard)) if (!quellen.has(k)) delete z.blizzard[k];
  const unterboten = unterbotenPruefen(z);

  // Symbole
  let geholt = 0;
  for (const [name, i] of Object.entries(z.items)) {
    if (i.bild !== undefined || geholt++ >= 40) continue;
    try {
      const id = name.match(/^i(\d+)/)[1];
      const m = await (await u.blizzard('eu', `/data/wow/media/item/${id}`, 'static')).json();
      i.bild = m.assets?.find((x) => x.key === 'icon')?.value || '';
    } catch (f) { if (f.status === 404) i.bild = ''; }
  }

  // Mitteilungen
  z.wartend.push(...mitteilungen(z, einst, verkaeufe, unterboten));
  z.wartend = z.wartend.slice(-6);
  const senden = [];
  if (einst.test && einst.test !== z.test) {
    z.test = einst.test;
    senden.push({ titel: 'Auktionshaus', text: 'Mitteilungen funktionieren.' });
  }
  if (!istRuhe(einst, jetzt)) senden.push(...z.wartend.splice(0));
  if (!einst.push) z.wartend = [];
  else {
    for (const m of senden) {
      try {
        const p = pushAnfrage(einst.push.abo, einst.push.vapid, m, `https://github.com/${env.GITHUB_REPOSITORY}`);
        const r = await u.holen(einst.push.abo.endpoint, { method: 'POST', ...p });
        log('Mitteilung:', r.status);
        if (r.status === 404 || r.status === 410) z.hinweis = 'Mitteilungen sind abgelaufen. Bitte in der Verwaltung neu einschalten.';
        else if (!r.ok) z.hinweis = `Mitteilung nicht zugestellt (Fehler ${r.status}).`;
      } catch (f) { log('Mitteilung fehlgeschlagen:', f.message); z.hinweis = 'Mitteilung konnte nicht gesendet werden.'; }
    }
  }

  z.lauf = jetzt;
  aufraeumen(z, jetzt, marken, P ? Object.values(P.inhalt.l) : []);
  await u.schreiben('stand.json', verschluesseln(z, pw, alt?.paket.s), alt?.sha);
  if (P && preiseNeu) {
    try {
      const tageNeu = preiseAufraeumen(P.inhalt, PT.inhalt, jetzt);
      // Tageswerte zuerst: Geht das schief, sind die Stundenwerte noch da
      if (tageNeu) {
        let paket;
        // GitHub liefert Dateien über 1 MB nicht mehr direkt aus
        for (const tage of [PREIS_TAGE, 180, 90, 30]) {
          tageKuerzen(PT.inhalt, jetzt, tage);
          paket = verschluesseln(PT.inhalt, pw, PT.salz);
          if (JSON.stringify(paket).length < 900000) break;
        }
        await u.schreiben('preistage.json', paket, PT.sha);
      }
      await u.schreiben('preise.json', verschluesseln(P.inhalt, pw, P.salz), P.sha);
      log('Preise:', Object.keys(P.inhalt.l).length, 'Items');
    } catch (f) { log('Preise nicht gespeichert:', f.message); }
  }
  await u.wachHalten();
  log(`Fertig: ${z.auktionen.length} laufend, ${verkaeufe.length} Änderungen`);
  return z;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  lauf(process.env, umgebung(process.env)).catch((f) => {
    console.error('FEHLER:', f.message);
    process.exit(1);
  });
}
