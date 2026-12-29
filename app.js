'use strict';
/*
 * DGUV-V3 Prüfungen
 * © 2026 Maik Feyer. Alle Rechte vorbehalten. Nutzung, Vervielfältigung und Weitergabe nur mit schriftlicher Erlaubnis des Urhebers.
 *
 * Sicherheit:
 * - Alle Kundendaten, Fotos und Dokumente werden mit AES-256-GCM verschlüsselt – im Browser und in Google Drive.
 * - Der Datenschlüssel ist mit dem App-Passwort geschützt (PBKDF2-SHA-256, 600.000 Runden) und liegt
 *   unverschlüsselt nur im Arbeitsspeicher, solange die App entsperrt ist.
 * - Nach 10 Minuten ohne Bedienung sperrt sich die App selbst.
 */

// Nicht in fremde Seiten einbetten lassen (Schutz vor untergeschobenen Klicks)
if (window.top !== window.self) { document.documentElement.innerHTML = ''; throw new Error('Einbettung nicht erlaubt'); }

const KEY_ALT = 'dguv-v3-daten';          // frühere, unverschlüsselte Ablage
const KEY = 'dguv-v3-daten-enc';           // verschlüsselte Daten
const SKEY = 'dguv-v3-schluessel';         // mit dem Passwort geschützter Datenschlüssel
const FKEY = 'dguv-v3-fehlversuche';
const DKEY = 'dguv-v3-dateien-verschluesselt';
const SPERRE_MINUTEN = 10;
const PBKDF2_RUNDEN = 600000;
const MIN_PASSWORT = 10;
const URHEBER = '© 2026 Maik Feyer · Alle Rechte vorbehalten · Nutzung nur mit Erlaubnis des Urhebers';

const KATS = [
  { id: 'verteilungen', name: 'Verteilungen', einzahl: 'Verteilung', icon: '⚡', intervall: 48 },
  { id: 'maschinen',    name: 'Maschinen',    einzahl: 'Maschine',   icon: '⚙️', intervall: 12 },
  { id: 'tore',         name: 'Tore',         einzahl: 'Tor',        icon: '🚪', intervall: 12 },
  { id: 'kraene',       name: 'Kräne',        einzahl: 'Kran',       icon: '🏗️', intervall: 12 },
];

const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const lesenJson = k => { try { return JSON.parse(localStorage.getItem(k)); } catch (e) { return null; } };

let db = null;      // Daten – erst nach dem Entsperren vorhanden
let dek = null;     // Datenschlüssel – nur im Arbeitsspeicher
let schluessel = lesenJson(SKEY);   // { v, id, salt, iter, wrapped, geaendert }

// Ältere Daten: einzelnes "Ergebnis: Mangel" wird zu einem Eintrag in der Mängelliste
function migrieren(d) {
  d.kunden.forEach(k => k.gebaeude.forEach(g => g.items.forEach(it => {
    if (!Array.isArray(it.maengel)) {
      it.maengel = it.ergebnis === 'mangel'
        ? [{ id: uid(), text: it.bemerkung || 'Mangel festgestellt', datum: it.letztePruefung || '', behoben: false }] : [];
    }
    delete it.ergebnis;
  })));
  return d;
}

/* ---------- Verschlüsselung ---------- */
const te = new TextEncoder(), td = new TextDecoder();
function zuB64(buf) {
  const b = new Uint8Array(buf); let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
function vonB64(s) {
  const bin = atob(s), b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}
async function kekAus(passwort, salt, runden) {
  const basis = await crypto.subtle.importKey('raw', te.encode(passwort), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: runden, hash: 'SHA-256' },
    basis, { name: 'AES-KW', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}
async function schluesselVerpacken(dekExportierbar, passwort, alt) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const kek = await kekAus(passwort, salt, PBKDF2_RUNDEN);
  const wrapped = await crypto.subtle.wrapKey('raw', dekExportierbar, kek, 'AES-KW');
  return { v: 1, id: alt?.id || uid(), salt: zuB64(salt), iter: PBKDF2_RUNDEN, wrapped: zuB64(wrapped), geaendert: Date.now() };
}
// Liefert den Datenschlüssel; wirft bei falschem Passwort
async function schluesselOeffnen(s, passwort, exportierbar = false) {
  const kek = await kekAus(passwort, vonB64(s.salt), s.iter);
  return crypto.subtle.unwrapKey('raw', vonB64(s.wrapped), kek, 'AES-KW',
    { name: 'AES-GCM', length: 256 }, exportierbar, ['encrypt', 'decrypt']);
}
async function verschluesseln(bytes, key = dek) {
  if (!key) throw new Error('gesperrt');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return out;
}
async function entschluesseln(bytes, key = dek) {
  if (!key) throw new Error('gesperrt');
  const b = new Uint8Array(bytes);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12) }, key, b.subarray(12)));
}
const jsonVer = (o, key) => verschluesseln(te.encode(JSON.stringify(o)), key);
const jsonEnt = async (b, key) => JSON.parse(td.decode(await entschluesseln(b, key)));

/* ---------- Dateien (Fotos, Dokumente) – verschlüsselt in IndexedDB ---------- */
const DOKARTEN = [
  { id: 'plan', name: 'Plan' }, { id: 'anleitung', name: 'Anleitung' },
  { id: 'bericht', name: 'Prüfbericht' }, { id: 'sonstiges', name: 'Sonstiges' },
];
const dokArt = (id, kt) => id === 'plan' ? (kt.id === 'verteilungen' ? 'Verteilungsplan' : 'Schaltplan')
  : (DOKARTEN.find(a => a.id === id) || DOKARTEN[3]).name;
let idbP;
function idb() {
  return idbP ||= new Promise((res, rej) => {
    const r = indexedDB.open('dguv-v3-dateien', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('dateien');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function dateiOp(mode, fn) {
  const d = await idb();
  return new Promise((res, rej) => {
    const tx = d.transaction('dateien', mode), rq = fn(tx.objectStore('dateien'));
    tx.oncomplete = () => res(rq?.result); tx.onerror = tx.onabort = () => rej(tx.error);
  });
}
const dateiRoh = id => dateiOp('readonly', s => s.get(id));
async function dateiPut(id, blob) {
  const daten = await verschluesseln(new Uint8Array(await blob.arrayBuffer()));
  return dateiOp('readwrite', s => s.put({ v: 1, typ: blob.type || '', daten }, id));
}
async function dateiGet(id) {
  const r = await dateiRoh(id);
  if (!r) return null;
  if (r instanceof Blob) return r;   // Altbestand vor der Verschlüsselung
  return new Blob([await entschluesseln(r.daten)], { type: r.typ });
}
const dateiDel = ids => ids.length ? dateiOp('readwrite', s => { ids.forEach(i => s.delete(i)); }) : Promise.resolve();
// Unverschlüsselte Altdateien einmalig verschlüsseln
async function altDateienVerschluesseln() {
  if (localStorage.getItem(DKEY)) return;
  const keys = await dateiOp('readonly', s => s.getAllKeys());
  for (const k of keys) {
    const r = await dateiRoh(k);
    if (r instanceof Blob) await dateiPut(k, r);
  }
  localStorage.setItem(DKEY, '1');
}
// Alle Datei-Einträge unterhalb eines Objekts (Kunde, Gebäudeteil, Bauteil, Mangel)
function dateiEintraege(o, out = []) {
  if (Array.isArray(o)) o.forEach(x => dateiEintraege(x, out));
  else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) {
    if ((k === 'fotos' || k === 'dokumente') && Array.isArray(v)) out.push(...v);
    else if (k === 'unterschrift' && v && typeof v === 'object' && v.id) out.push(v);   // Unterschriftsbild eines Nutzers
    else dateiEintraege(v, out);
  }
  return out;
}
const dateiIds = o => dateiEintraege(o).map(f => f.id);
function typRaten(f) {
  if (f.typ) return f.typ;
  const n = (f.datei || f.name || '').toLowerCase();
  if (n.endsWith('.pdf')) return 'application/pdf';
  if (/\.jpe?g$/.test(n)) return 'image/jpeg';
  if (n.endsWith('.png')) return 'image/png';
  if (n.endsWith('.txt')) return 'text/plain';
  return '';
}
// Datei lokal holen; fehlt sie auf diesem Gerät, aus Google Drive nachladen (bleibt verschlüsselt gespeichert)
async function dateiHolen(id) {
  const lokal = await dateiGet(id);
  if (lokal) return lokal;
  const f = dateiEintraege(db).find(x => x.id === id);
  if (!f?.driveId || !angemeldet()) return null;
  try {
    const bytes = new Uint8Array(await (await drive(`/drive/v3/files/${f.driveId}?alt=media`)).arrayBuffer());
    const klar = await entschluesseln(bytes);   // prüft zugleich, dass die Datei unverändert ist
    const typ = typRaten(f);
    await dateiOp('readwrite', s => s.put({ v: 1, typ, daten: bytes }, id));
    return new Blob([klar], { type: typ });
  } catch (e) { return null; }
}
// Dateien lokal löschen und zum Löschen in Drive vormerken
function dateienEntfernen(eintraege) {
  const driveIds = eintraege.map(f => f.driveId).filter(Boolean);
  if (driveIds.length) { cloud.loeschen = [...(cloud.loeschen || []), ...driveIds]; cloudSave(); syncPlanen(); }
  return dateiDel(eintraege.map(f => f.id));
}
// Handyfotos auf max. 1600 px verkleinern, damit Speicher und Sicherung klein bleiben
async function bildVerkleinern(file) {
  try {
    const bmp = await createImageBitmap(file);
    const f = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
    const c = document.createElement('canvas');
    c.width = Math.round(bmp.width * f); c.height = Math.round(bmp.height * f);
    c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
    return (await new Promise(r => c.toBlob(r, 'image/jpeg', 0.82))) || file;
  } catch (e) { return file; }
}
async function fotosSpeichern(files) {
  const out = [];
  for (const f of files) {
    const id = uid(), bild = await bildVerkleinern(f);
    await dateiPut(id, bild);
    out.push({ id, name: f.name, typ: bild.type || 'image/jpeg' });
  }
  return out;
}
let bildUrls = [];
async function ladeBilder(root) {
  for (const img of root.querySelectorAll('img[data-file]')) {
    const blob = await dateiHolen(img.dataset.file);
    if (blob && img.isConnected) { const u = URL.createObjectURL(blob); bildUrls.push(u); img.src = u; }
  }
}
navigator.storage?.persist?.();

function heute() { const d = new Date(); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 10); }
const datumDE = d => d.toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric' });

// Speichern: verschlüsselt, in der Reihenfolge der Aufrufe
let schreibKette = Promise.resolve();
function speichernRoh() {
  if (!dek || !db) return schreibKette;
  const text = JSON.stringify(db), key = dek;
  schreibKette = schreibKette
    .then(async () => localStorage.setItem(KEY, zuB64(await verschluesseln(te.encode(text), key))))
    .catch(() => alert('Speichern fehlgeschlagen. Möglicherweise ist der Speicher des Browsers voll.'));
  return schreibKette;
}
// Jede Änderung bekommt einen Zeitstempel; daran erkennt die Cloud-Synchronisierung, welcher Stand neuer ist
function speichern() { db.stand = Math.max(Date.now(), (db.stand || 0) + 1); speichernRoh(); syncPlanen(); }
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const datum = iso => iso ? iso.split('-').reverse().join('.') : '–';

/* ---------- Prüfstatus ---------- */
function faellig(it) {
  if (!it.letztePruefung) return null;
  const d = new Date(it.letztePruefung + 'T00:00:00');
  d.setMonth(d.getMonth() + (Number(it.intervall) || 12));
  return d;
}
function status(it) {
  if ((it.maengel || []).some(m => !m.behoben)) return 'mangel';
  if (!it.letztePruefung) return 'offen';
  const tage = (faellig(it) - new Date()) / 864e5;
  if (tage < 0) return 'ueberfaellig';
  if (tage <= 30) return 'bald';
  return 'ok';
}
const STATUS = {
  ok:           ['b-ok',   'Geprüft'],
  bald:         ['b-warn', 'Bald fällig'],
  ueberfaellig: ['b-bad',  'Überfällig'],
  mangel:       ['b-bad',  'Mangel'],
  offen:        ['b-open', 'Noch nicht geprüft'],
};
function zusammenfassung(items) {
  const z = { ok: 0, bald: 0, ueberfaellig: 0, mangel: 0, offen: 0 };
  items.forEach(it => z[status(it)]++);
  return z;
}
function badges(items) {
  if (!items.length) return '<div class="badges"><span class="badge b-open">Keine Einträge</span></div>';
  const z = zusammenfassung(items);
  const teile = [];
  if (z.ok) teile.push(`<span class="badge b-ok">${z.ok} geprüft</span>`);
  if (z.bald) teile.push(`<span class="badge b-warn">${z.bald} bald fällig</span>`);
  if (z.ueberfaellig) teile.push(`<span class="badge b-bad">${z.ueberfaellig} überfällig</span>`);
  if (z.mangel) teile.push(`<span class="badge b-bad">${z.mangel} mit Mangel</span>`);
  if (z.offen) teile.push(`<span class="badge b-open">${z.offen} offen</span>`);
  return `<div class="badges">${teile.join('')}</div>`;
}
const alleItems = k => k.gebaeude.flatMap(g => g.items);

/* ---------- Suche und Filter ---------- */
// Nur im Arbeitsspeicher – Suchbegriffe werden nirgends gespeichert
const suche = { text: '', filter: '' };
const FILTER = [['', 'Alle'], ['faellig', 'Fällig'], ['mangel', 'Mangel'], ['geprueft', 'Geprüft']];
// Fällig: überfällig oder in den nächsten 30 Tagen fällig – auch wenn zusätzlich ein Mangel offen ist
const faelligBald = it => { const f = faellig(it); return !!f && (f - new Date()) / 864e5 <= 30; };
const passtFilter = it => !suche.filter
  || (suche.filter === 'faellig' ? faelligBald(it)
    : suche.filter === 'mangel' ? (it.maengel || []).some(m => !m.behoben)
    : status(it) === 'ok');
// Groß-/Kleinschreibung und Umlaute egal: „kuche“ und „kueche“ finden „Küche“
const normal = s => String(s ?? '').toLocaleLowerCase('de').replace(/ß/g, 'ss').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
  .replace(/([aou])e/g, '$1');
const suchWoerter = () => normal(suche.text).split(/\s+/).filter(Boolean);
const passtText = (woerter, ...felder) => { const h = normal(felder.join(' ')); return woerter.every(w => h.includes(w)); };
const sucheAktiv = () => !!(suche.text.trim() || suche.filter);
// Bauteil passt zu Suchtext und Filter? Gesucht wird in Name, Standort, Bemerkung, Gebäudeteil, Kunde und Art
function itemPasst(k, g, it, woerter = suchWoerter()) {
  const kt = KATS.find(x => x.id === it.typ);
  return passtFilter(it) && passtText(woerter, it.name, it.standort, it.bemerkung, g.name, k.name, k.ort, kt?.name, kt?.einzahl);
}
// Beim Filter „Fällig“ das Dringendste zuerst
const trefferSortieren = liste => suche.filter === 'faellig'
  ? liste.sort((a, b) => (faellig(a.it) || 0) - (faellig(b.it) || 0)) : liste;
let trefferAnzeigen = null;   // baut die Trefferliste der aktuellen Ansicht neu auf (ohne das Suchfeld anzufassen)
function trefferZeigen() {
  const t = document.getElementById('treffer');
  if (t && trefferAnzeigen) t.innerHTML = trefferAnzeigen();
}
function suchLeiste(platzhalter) {
  return `<div class="suchleiste">
    <input type="search" id="suchfeld" placeholder="${esc(platzhalter)}" value="${esc(suche.text)}"
      autocomplete="off" enterkeyhint="search" aria-label="Suchen">
    <div class="umschalter"><span role="group" aria-label="Nach Status filtern">${FILTER.map(([id, t]) =>
      `<button class="${suche.filter === id ? 'aktiv' : ''}" data-act="filter" data-id="${id}" aria-pressed="${suche.filter === id}">${t}</button>`).join('')}</span></div>
  </div>`;
}
const trefferZahl = n => `<p class="trefferinfo">${n} Treffer${suche.filter ? ` · Filter: ${FILTER.find(f => f[0] === suche.filter)[1]}` : ''}</p>`;

/* ---------- Sperre ---------- */
const entsperrt = () => !!dek && !!db;
let letzteAktivitaet = Date.now();
['pointerdown', 'keydown', 'touchstart', 'wheel'].forEach(t =>
  addEventListener(t, () => { letzteAktivitaet = Date.now(); }, { passive: true, capture: true }));
const sperrzeitAbgelaufen = () => Date.now() - letzteAktivitaet > SPERRE_MINUTEN * 6e4;
setInterval(() => { if (entsperrt() && sperrzeitAbgelaufen()) sperren(); }, 20000);

function sperren() {
  eingabenSichern();   // noch nicht gespeicherte Protokolleingaben vorher verschlüsselt ablegen
  dek = null; db = null; fotoZiel = null;
  clearTimeout(syncTimer);
  if (dlg.open) dlg.close();
  render();
}
function fehlStand() { return lesenJson(FKEY) || { n: 0, bis: 0 }; }
// App-Passwort prüfen (liefert den Datenschlüssel); nach Fehlversuchen wächst die Wartezeit
async function passwortPruefen(passwort) {
  const f = fehlStand();
  if (Date.now() < f.bis) throw new Error(`Zu viele Fehlversuche. Bitte ${Math.ceil((f.bis - Date.now()) / 1000)} Sekunden warten.`);
  let key;
  try { key = await schluesselOeffnen(schluessel, passwort); }
  catch (e) {
    f.n++;
    if (f.n >= 3) f.bis = Date.now() + Math.min(300, 5 * 2 ** (f.n - 3)) * 1000;   // 5 s, 10 s, 20 s … max. 5 min
    localStorage.setItem(FKEY, JSON.stringify(f));
    throw new Error('Falsches Passwort.');
  }
  localStorage.removeItem(FKEY);
  return key;
}
async function entsperren(passwort) {
  dek = await passwortPruefen(passwort);
  await lokaleDatenLaden();
  letzteAktivitaet = Date.now();
  render(); sync();
}
// Verschlüsselte Daten laden; unverschlüsselte Altdaten dabei einmalig übernehmen und verschlüsseln
async function lokaleDatenLaden() {
  const enc = localStorage.getItem(KEY);
  if (enc) db = migrieren(await jsonEnt(vonB64(enc)));
  else {
    const alt = lesenJson(KEY_ALT);
    db = alt && Array.isArray(alt.kunden) ? migrieren(alt) : { kunden: [] };
  }
  await altDateienVerschluesseln();
  await speichernRoh();
  if (localStorage.getItem(KEY)) localStorage.removeItem(KEY_ALT);
}
async function passwortFestlegen(passwort) {
  const dekX = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const s = await schluesselVerpacken(dekX, passwort);
  // erst den geschützten Schlüssel sichern, dann damit verschlüsseln – so geht nie etwas verloren
  localStorage.setItem(SKEY, JSON.stringify(s));
  schluessel = s;
  dek = await crypto.subtle.importKey('raw', await crypto.subtle.exportKey('raw', dekX), 'AES-GCM', false, ['encrypt', 'decrypt']);
  await lokaleDatenLaden();
  letzteAktivitaet = Date.now();
  render(); sync();
}

/* ---------- Routing ---------- */
const app = document.getElementById('app');
const crumbs = document.getElementById('crumbs');
window.addEventListener('hashchange', () => { eingabenSichern(); render(); window.scrollTo(0, 0); });

function render() {
  bildUrls.forEach(u => URL.revokeObjectURL(u)); bildUrls = [];
  const gesperrt = !entsperrt();
  document.body.classList.toggle('gesperrt', gesperrt);
  if (gesperrt) {
    crumbs.innerHTML = ''; document.getElementById('bottom').innerHTML = '';
    return viewSperre();
  }
  nutzerKnopf();
  trefferAnzeigen = null;
  // Erst arbeiten, wenn auf diesem Gerät ein Nutzer gewählt ist (die Adresse bleibt erhalten, z. B. nach einem QR-Scan)
  if (!aktuellerNutzer()) {
    crumbs.innerHTML = ''; document.getElementById('bottom').innerHTML = '';
    return viewNutzerWahl();
  }
  const p = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const kunde = p[0] === 'k' ? db.kunden.find(k => k.id === p[1]) : null;
  const geb = kunde && p[2] === 'g' ? kunde.gebaeude.find(g => g.id === p[3]) : null;
  const kat = geb && p[4] ? KATS.find(k => k.id === p[4]) : null;
  const item = kat && p[5] ? geb.items.find(i => i.id === p[5]) : null;
  if (kat && p[5] && !item) { location.hash = `#/k/${kunde.id}/g/${geb.id}/${kat.id}`; return; }
  const prot = item && p[6] === 'p' ? (item.protokolle || []).find(x => x.id === p[7]) : null;
  if (item && p[6] === 'p' && !prot) { location.hash = `#/k/${kunde.id}/g/${geb.id}/${kat.id}/${item.id}`; return; }
  // Kategorie-Liste: über alle Kunden (#/liste/x) oder für einen Kunden (#/k/ID/liste/x)
  const listKat = p[0] === 'liste' ? KATS.find(k => k.id === p[1])
    : kunde && p[2] === 'liste' ? KATS.find(k => k.id === p[3]) : null;
  const basis = kunde ? `#/k/${kunde.id}/liste/` : '#/liste/';
  document.getElementById('bottom').innerHTML =
    `<a href="#/" class="${p.length ? '' : 'active'}"><span class="icon">🏠</span>Übersicht</a>` +
    KATS.map(kt => `<a href="${basis}${kt.id}" class="${listKat === kt ? 'active' : ''}"><span class="icon">${kt.icon}</span>${kt.name}</a>`).join('');

  const c = ['<a href="#/">Kunden</a>'];
  if (kunde) c.push(`<a href="#/k/${kunde.id}">${esc(kunde.name)}</a>`);
  if (geb) c.push(`<a href="#/k/${kunde.id}/g/${geb.id}">${esc(geb.name)}</a>`);
  if (kat) c.push(`<a href="#/k/${kunde.id}/g/${geb.id}/${kat.id}">${kat.name}</a>`);
  if (item) c.push(prot ? `<a href="#/k/${kunde.id}/g/${geb.id}/${kat.id}/${item.id}">${esc(item.name)}</a>` : `<span>${esc(item.name)}</span>`);
  if (prot) c.push('<span>Prüfprotokoll</span>');
  if (listKat) c.push(`<span>Alle ${listKat.name}</span>`);
  crumbs.innerHTML = c.join('<span>›</span>');

  if (p[0] === 'qr') viewQr(p[1]);
  else if (listKat) viewListe(kunde, listKat);
  else if (prot) viewProtokoll(kunde, geb, kat, item, prot);
  else if (item) viewItem(kunde, geb, kat, item);
  else if (kat) viewItems(kunde, geb, kat);
  else if (geb) viewGebaeude(kunde, geb);
  else if (kunde) viewKunde(kunde);
  else viewKunden();
}

/* ---------- Sperrbildschirm und Einrichtung ---------- */
let einrichtungsSchritt = 'start';
function viewSperre() {
  if (schluessel) {
    const f = fehlStand();
    app.innerHTML = `<div class="sperre">
      <div class="schloss">🔒</div><h1>App gesperrt</h1>
      <p class="sub">Gib dein App-Passwort ein, um die Kundendaten zu entschlüsseln.</p>
      <form id="sperrForm">
        <label>App-Passwort<input type="password" name="pw" autocomplete="current-password" required autofocus></label>
        <div class="fehlertext" id="sperrFehler">${f.n >= 3 ? 'Mehrere Fehlversuche – nach jedem weiteren wächst die Wartezeit.' : ''}</div>
        <button class="primary voll" type="submit">Entsperren</button>
      </form>
      <p><button class="link" type="button" id="vergessenBtn">Passwort vergessen?</button></p>
      <p class="urheber">${URHEBER}</p>
    </div>`;
    const form = document.getElementById('sperrForm');
    form.onsubmit = async e => {
      e.preventDefault();
      const knopf = form.querySelector('button'), feldPw = form.pw;
      knopf.disabled = true; knopf.textContent = 'Prüfe …';
      try { await entsperren(feldPw.value); }
      catch (err) {
        document.getElementById('sperrFehler').textContent = err.message;
        knopf.disabled = false; knopf.textContent = 'Entsperren'; feldPw.value = ''; feldPw.focus();
      }
    };
    document.getElementById('vergessenBtn').onclick = vergessenDialog;
    return;
  }
  if (einrichtungsSchritt === 'passwort') {
    app.innerHTML = `<div class="sperre">
      <div class="schloss">🔑</div><h1>App-Passwort festlegen</h1>
      <p class="sub">Mit diesem Passwort werden alle Kundendaten, Fotos und Dokumente verschlüsselt – auf diesem Gerät und in Google Drive.
        Nimm mindestens ${MIN_PASSWORT} Zeichen, am besten einen Satz, den nur du kennst.</p>
      <form id="pwForm">
        <label>Neues App-Passwort<input type="password" name="pw" autocomplete="new-password" minlength="${MIN_PASSWORT}" required autofocus></label>
        <label>Passwort wiederholen<input type="password" name="pw2" autocomplete="new-password" required></label>
        <label class="haken"><input type="checkbox" name="ok" required>
          <span>Ich habe verstanden: <b>Wenn ich das Passwort vergesse, sind die Daten verloren.</b> Niemand kann es zurücksetzen.</span></label>
        <div class="fehlertext" id="pwFehler"></div>
        <button class="primary voll" type="submit">Passwort festlegen</button>
      </form>
    </div>`;
    const form = document.getElementById('pwForm');
    form.onsubmit = async e => {
      e.preventDefault();
      const fehler = document.getElementById('pwFehler');
      if (form.pw.value.length < MIN_PASSWORT) return fehler.textContent = `Das Passwort muss mindestens ${MIN_PASSWORT} Zeichen haben.`;
      if (form.pw.value !== form.pw2.value) return fehler.textContent = 'Die beiden Passwörter stimmen nicht überein.';
      form.querySelector('button').disabled = true;
      try { await passwortFestlegen(form.pw.value); }
      catch (err) { fehler.textContent = 'Einrichtung fehlgeschlagen: ' + err.message; form.querySelector('button').disabled = false; }
    };
    return;
  }
  app.innerHTML = `<div class="sperre">
    <div class="schloss">🔐</div><h1>Sichere Einrichtung</h1>
    <p class="sub">Die Kundendaten werden ab jetzt mit einem App-Passwort verschlüsselt. Ohne das Passwort kann sie niemand lesen –
      weder jemand mit Zugriff auf dieses Gerät noch Google.</p>
    <div class="fehlertext" id="einrFehler"></div>
    <button class="primary voll" id="einrGoogle">Mit Google anmelden und fortfahren</button>
    <p class="sub klein">Die App prüft dabei, ob du auf einem anderen Gerät schon ein App-Passwort festgelegt hast.</p>
    <p><button class="link" type="button" id="einrOhne">Ohne Google Drive fortfahren</button></p>
  </div>`;
  document.getElementById('einrOhne').onclick = () => { einrichtungsSchritt = 'passwort'; render(); };
  document.getElementById('einrGoogle').onclick = async e => {
    e.target.disabled = true; e.target.textContent = 'Verbinde …';
    try {
      if (!cloud.clientId) { cloud = { clientId: STANDARD_CLIENT_ID, loeschen: [] }; cloudSave(); }
      if (!angemeldet()) await anmelden();
      await ordnerSichern();
      const f = await dateiImOrdner(SCHLUESSEL_NAME, 'id');
      if (f) {
        const s = await driveJson(`/drive/v3/files/${f.id}?alt=media`);
        localStorage.setItem(SKEY, JSON.stringify(s)); schluessel = s;
        cloud.migriert = true; cloudSave();   // Drive ist bereits auf Verschlüsselung umgestellt
      } else einrichtungsSchritt = 'passwort';
      render();
      if (schluessel) document.getElementById('sperrFehler').textContent = 'Gib das App-Passwort ein, das du auf dem anderen Gerät festgelegt hast.';
    } catch (err) {
      document.getElementById('einrFehler').textContent = 'Anmeldung fehlgeschlagen: ' + err.message;
      e.target.disabled = false; e.target.textContent = 'Mit Google anmelden und fortfahren';
    }
  };
}

function vergessenDialog() {
  dlg.innerHTML = `<h2>Passwort vergessen</h2>
    <p>Das App-Passwort lässt sich nicht wiederherstellen – das ist Absicht, sonst wären die Daten nicht wirklich geschützt.
      Ohne Passwort sind die verschlüsselten Daten nicht mehr lesbar.</p>
    <p>Wenn du es sicher nicht mehr weißt, bleibt nur ein Neuanfang:</p>
    <div class="dlg-actions spalte">
      <button class="danger" data-geraet>Nur dieses Gerät zurücksetzen</button>
      <button class="danger" data-alles>Alles löschen – auch in Google Drive</button>
      <button data-close>Abbrechen</button>
    </div>`;
  dlg.querySelector('[data-close]').onclick = () => dlg.close();
  dlg.querySelector('[data-geraet]').onclick = async () => {
    if (prompt('Alle Daten auf DIESEM Gerät werden gelöscht. Die Daten in Google Drive bleiben (verschlüsselt) erhalten.\n\nZum Bestätigen LÖSCHEN eintippen:') !== 'LÖSCHEN') return;
    await geraetZuruecksetzen(); dlg.close(); render();
  };
  dlg.querySelector('[data-alles]').onclick = async () => {
    if (prompt('Alle Daten auf diesem Gerät UND der Ordner „' + ORDNER + '“ in Google Drive werden endgültig gelöscht.\n\nZum Bestätigen LÖSCHEN eintippen:') !== 'LÖSCHEN') return;
    try {
      if (!cloud.clientId) cloud = { clientId: STANDARD_CLIENT_ID, loeschen: [] };
      if (!angemeldet()) await anmelden();
      await ordnerSichern();
      await drive(`/drive/v3/files/${cloud.folderId}`, { method: 'DELETE' });
    } catch (err) {
      if (!confirm('Google Drive konnte nicht geleert werden (' + err.message + ').\nTrotzdem dieses Gerät zurücksetzen?')) return;
    }
    await geraetZuruecksetzen(); dlg.close(); render();
  };
  dlg.classList.remove('breit');
  dlg.showModal();
}
async function geraetZuruecksetzen() {
  [KEY, KEY_ALT, SKEY, FKEY, DKEY, NKEY, AKEY, PFKEY].forEach(k => localStorage.removeItem(k));
  await dateiOp('readwrite', s => s.clear());
  cloud = { clientId: cloud.clientId || STANDARD_CLIENT_ID, loeschen: [] }; cloudSave();
  schluessel = null; dek = null; db = null; einrichtungsSchritt = 'start';
}

/* ---------- Nutzer ----------
 * Mehrere Prüfer teilen sich die Kundendaten (ein App-Passwort, ein Google-Konto). Jeder Nutzer hat Namen, PIN und
 * Unterschrift; auf jedem Gerät wird ein Nutzer gewählt (nur auf dem Gerät gespeichert). Die PIN verhindert, dass jemand
 * versehentlich oder beiläufig unter fremdem Namen arbeitet oder fremde Unterschriften einsetzt. Die Daten selbst
 * schützt weiterhin das App-Passwort – wer es kennt, kann technisch alles lesen.
 */
const NKEY = 'dguv-v3-nutzer', AKEY = 'dguv-v3-kundenansicht', PFKEY = 'dguv-v3-pin-fehlversuche';
const PIN_RUNDEN = 150000;
const nutzerListe = () => db?.nutzer || [];
function aktuellerNutzer() {
  if (!db) return null;
  const id = localStorage.getItem(NKEY);
  return id ? nutzerListe().find(n => n.id === id) || null : null;
}
const nutzerName = id => nutzerListe().find(n => n.id === id)?.name || '';
const nutzerOptionen = gewaehlt => nutzerListe().map(n =>
  `<option value="${esc(n.id)}" ${n.id === gewaehlt ? 'selected' : ''}>${esc(n.name)}</option>`).join('');
const kundenAnsicht = () => localStorage.getItem(AKEY) === 'alle' ? 'alle' : 'meine';
// „Meine Kunden“: mir zugeordnet oder niemandem (auch wenn der zuständige Nutzer entfernt wurde)
function sichtbareKunden() {
  if (kundenAnsicht() === 'alle') return db.kunden;
  const ich = aktuellerNutzer()?.id, ids = new Set(nutzerListe().map(n => n.id));
  return db.kunden.filter(k => k.zustaendig === ich || !ids.has(k.zustaendig));
}
function nutzerKnopf() {
  const b = document.getElementById('nutzerBtn'), n = entsperrt() ? aktuellerNutzer() : null;
  b.hidden = !n; b.textContent = '👤 ' + (n ? n.name : '');
}

async function pinHash(pin, saltB64, runden = PIN_RUNDEN) {
  const salt = saltB64 ? vonB64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const basis = await crypto.subtle.importKey('raw', te.encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: runden, hash: 'SHA-256' }, basis, 256);
  return { salt: zuB64(salt), hash: zuB64(bits), iter: runden };
}
// Nach drei falschen PINs wächst die Wartezeit (je Nutzer, auf diesem Gerät)
async function pinPruefen(n, pin) {
  const alle = lesenJson(PFKEY) || {}, f = alle[n.id] || { n: 0, bis: 0 };
  if (Date.now() < f.bis) throw meldung(`Zu viele Fehlversuche. Bitte ${Math.ceil((f.bis - Date.now()) / 1000)} Sekunden warten.`);
  const ok = !!n.pin && (await pinHash(pin, n.pin.salt, n.pin.iter)).hash === n.pin.hash;
  if (ok) delete alle[n.id];
  else { f.n++; if (f.n >= 3) f.bis = Date.now() + Math.min(300, 5 * 2 ** (f.n - 3)) * 1000; alle[n.id] = f; }
  localStorage.setItem(PFKEY, JSON.stringify(alle));
  return ok;
}
// Liefert 'ok', 'abbrechen' sowie – falls angeboten – 'ohne' oder 'vergessen'
function pinDialog(n, text, opt = {}) {
  return new Promise(res => {
    dlg.innerHTML = `<form method="dialog"><h2>PIN von ${esc(n.name)}</h2><p class="sub">${esc(text)}</p>
      <label>PIN<input type="password" name="pin" inputmode="numeric" autocomplete="off" maxlength="8" required autofocus></label>
      <div class="fehlertext" data-fehler></div>
      ${opt.vergessen ? '<p><button type="button" class="link" data-vergessen>PIN vergessen?</button></p>' : ''}
      <div class="dlg-actions">${opt.ohne ? `<button type="button" data-ohne>${esc(opt.ohne)}</button>` : ''}
        <button type="button" data-close>Abbrechen</button><button class="primary" type="submit">Weiter</button></div></form>`;
    const form = dlg.querySelector('form'), fehler = form.querySelector('[data-fehler]');
    const fertig = w => { dlg.oncancel = null; dlg.close(); res(w); };
    dlg.oncancel = () => { dlg.oncancel = null; res('abbrechen'); };
    form.querySelector('[data-close]').onclick = () => fertig('abbrechen');
    form.querySelector('[data-ohne]')?.addEventListener('click', () => fertig('ohne'));
    form.querySelector('[data-vergessen]')?.addEventListener('click', () => fertig('vergessen'));
    form.onsubmit = async e => {
      e.preventDefault();
      const knopf = form.querySelector('[type=submit]');
      knopf.disabled = true;
      try { if (await pinPruefen(n, form.pin.value)) return fertig('ok'); fehler.textContent = 'Falsche PIN.'; }
      catch (err) { fehler.textContent = err.nachricht || 'Die PIN konnte nicht geprüft werden.'; }
      knopf.disabled = false; form.pin.value = ''; form.pin.focus();
    };
    dlg.classList.remove('breit');
    dlg.showModal();
  });
}
// Für Eingriffe in fremde Nutzer (PIN vergessen, Nutzer entfernen) das App-Passwort verlangen
async function appPasswortBestaetigen(text) {
  let pw;
  try { pw = await passwortAbfragen('App-Passwort', text); } catch (e) { return false; }
  try { await passwortPruefen(pw); return true; }
  catch (e) { alert(e.message); return false; }
}

function viewNutzerWahl() {
  const liste = nutzerListe();
  if (!liste.length) {
    app.innerHTML = `<div class="sperre"><div class="schloss">👤</div><h1>Ersten Nutzer anlegen</h1>
      <p class="sub">Die App kann von mehreren Prüfern genutzt werden. Jeder bekommt einen eigenen Nutzer mit PIN und Unterschrift –
        die Unterschrift wird in die Word-Prüfprotokolle eingesetzt.</p>
      ${db.kunden.length ? `<p class="sub">Die vorhandenen ${db.kunden.length} Kunden werden diesem ersten Nutzer zugeordnet.
        Kollegen sehen sie trotzdem unter „Alle Kunden“.</p>`
      : cloud.clientId ? `<p class="sub">Nutzen Kollegen die App schon? Dann warte, bis der Abgleich mit Google Drive fertig ist –
        die vorhandenen Nutzer erscheinen dann hier.</p>` : ''}
      <button class="primary voll" data-act="nutzer-neu">Nutzer anlegen</button></div>`;
    return;
  }
  app.innerHTML = `<div class="sperre"><div class="schloss">👤</div><h1>Wer arbeitet an diesem Gerät?</h1>
    <p class="sub">Wähle deinen Nutzer und bestätige mit deiner PIN. Die Auswahl bleibt auf diesem Gerät gespeichert.</p>
    <div class="nutzerliste">${liste.map(n => `<button data-act="nutzer-waehlen" data-id="${esc(n.id)}">👤 ${esc(n.name)}</button>`).join('')}</div>
    <p><button class="link" data-act="nutzer-neu">Neuen Nutzer anlegen</button></p></div>`;
}
async function nutzerWaehlen(n) {
  const w = await pinDialog(n, 'Bitte gib deine PIN ein.', { vergessen: true });
  if (!entsperrt()) return;
  if (w === 'ok') { localStorage.setItem(NKEY, n.id); render(); }
  else if (w === 'vergessen' && await appPasswortBestaetigen(`Neue PIN für ${n.name} festlegen: Bitte zur Bestätigung das App-Passwort eingeben.`))
    nutzerForm(n, { pinPflicht: true, waehlen: true });
}
// Profil bearbeiten: mit der PIN dieses Nutzers oder – falls vergessen – mit dem App-Passwort
async function nutzerBearbeiten(n) {
  const w = await pinDialog(n, `Zum Bearbeiten bitte die PIN von ${n.name} eingeben.`, { vergessen: true });
  if (!entsperrt()) return;
  if (w === 'ok') nutzerForm(n);
  else if (w === 'vergessen' && await appPasswortBestaetigen(`Neue PIN für ${n.name} festlegen: Bitte zur Bestätigung das App-Passwort eingeben.`))
    nutzerForm(n, { pinPflicht: true });
}

function nutzerForm(n, opt = {}) {
  const pinPflicht = !n || opt.pinPflicht;
  formular(n ? `Nutzer: ${n.name}` : 'Neuer Nutzer',
    feld('Name (so erscheint er im Protokoll)', 'name', n?.name, 'required maxlength="40" autocomplete="off"' + (n ? '' : ' autofocus')) +
    `<div class="two">
      <label>${pinPflicht ? 'PIN (4–8 Ziffern)' : 'Neue PIN (leer = unverändert)'}<input type="password" name="pin" inputmode="numeric" autocomplete="new-password" maxlength="8" ${pinPflicht ? 'required' : ''}></label>
      <label>PIN wiederholen<input type="password" name="pin2" inputmode="numeric" autocomplete="new-password" maxlength="8" ${pinPflicht ? 'required' : ''}></label></div>` +
    `<div class="two">${feld('Messgerät', 'messgeraet', n?.messgeraet, 'maxlength="40"')}${feld('Seriennummer', 'seriennummer', n?.seriennummer, 'maxlength="40"')}</div>` +
    `<label>Unterschrift – mit Finger oder Stift ins Feld schreiben<canvas class="unterschriftfeld" aria-label="Unterschriftsfeld"></canvas></label>
     <div class="actions" style="justify-content:flex-start;margin:-4px 0 12px">
       <button type="button" class="small" data-leeren>Feld leeren</button>
       <button type="button" class="small" data-bild>Foto/Scan der Unterschrift …</button>
       <input type="file" accept="image/*" hidden data-bilddatei></div>`,
    async d => {
      const name = d.name.trim();
      if (!name) throw meldung('Bitte einen Namen eingeben.');
      if (nutzerListe().some(x => x.id !== n?.id && x.name.trim().toLowerCase() === name.toLowerCase())) throw meldung('Einen Nutzer mit diesem Namen gibt es schon.');
      if (d.pin || pinPflicht) {
        if (!/^\d{4,8}$/.test(d.pin)) throw meldung('Die PIN muss aus 4 bis 8 Ziffern bestehen.');
        if (d.pin !== d.pin2) throw meldung('Die beiden PINs stimmen nicht überein.');
      }
      const pin = d.pin ? await pinHash(d.pin) : null;
      let bild = null;
      if (pad.geaendert) {
        const blob = await pad.export();
        if (blob) { bild = { id: uid(), typ: 'image/png', name: 'unterschrift.png' }; await dateiPut(bild.id, blob); }
      }
      // ab hier ohne Warten: alle Änderungen auf einmal übernehmen
      const ziel = n ? nutzerListe().find(x => x.id === n.id) : { id: uid() };
      if (!ziel) throw meldung('Dieser Nutzer wurde inzwischen auf einem anderen Gerät entfernt.');
      const alt = pad.geaendert && ziel.unterschrift ? [ziel.unterschrift] : [];
      Object.assign(ziel, { name, messgeraet: d.messgeraet.trim(), seriennummer: d.seriennummer.trim() });
      if (pin) ziel.pin = pin;
      if (pad.geaendert) { if (bild) ziel.unterschrift = bild; else delete ziel.unterschrift; }
      if (!n) {
        if (!nutzerListe().length) db.kunden.forEach(k => { if (!k.zustaendig) k.zustaendig = ziel.id; });   // erster Nutzer übernimmt den Bestand
        (db.nutzer ||= []).push(ziel);
      }
      if (!aktuellerNutzer() || opt.waehlen) localStorage.setItem(NKEY, ziel.id);
      if (alt.length) dateienEntfernen(alt);
    });
  const pad = unterschriftPad(dlg.querySelector('canvas'));
  if (n?.unterschrift) dateiHolen(n.unterschrift.id).then(b => b && pad.vorlage(b)).catch(() => {});
  const datei = dlg.querySelector('[data-bilddatei]');
  dlg.querySelector('[data-leeren]').onclick = () => pad.leeren();
  dlg.querySelector('[data-bild]').onclick = () => datei.click();
  datei.onchange = async () => {
    const f = datei.files[0]; datei.value = '';
    if (f) try { await pad.bild(f, true); } catch (e) { alert('Das Bild konnte nicht gelesen werden.'); }
  };
}

// Zeichenfeld für die Unterschrift; das Ergebnis ist ein PNG mit durchsichtigem Hintergrund, knapp zugeschnitten
function unterschriftPad(canvas) {
  const B = 900, H = 300, FARBE = '#10204a';
  canvas.width = B; canvas.height = H;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const pad = { geaendert: false, leer: true };
  let zug = null;
  const punkt = e => { const r = canvas.getBoundingClientRect(); return [(e.clientX - r.left) * B / r.width, (e.clientY - r.top) * H / r.height]; };
  canvas.onpointerdown = e => {
    e.preventDefault(); canvas.setPointerCapture?.(e.pointerId);
    zug = punkt(e); pad.geaendert = true; pad.leer = false;
    ctx.fillStyle = FARBE; ctx.beginPath(); ctx.arc(zug[0], zug[1], 3, 0, 2 * Math.PI); ctx.fill();
  };
  canvas.onpointermove = e => {
    if (!zug) return;
    ctx.strokeStyle = FARBE; ctx.lineWidth = 6; ctx.lineCap = ctx.lineJoin = 'round';
    for (const ev of e.getCoalescedEvents?.() || [e]) {
      const p = punkt(ev);
      ctx.beginPath(); ctx.moveTo(zug[0], zug[1]); ctx.lineTo(p[0], p[1]); ctx.stroke(); zug = p;
    }
  };
  canvas.onpointerup = canvas.onpointercancel = () => { zug = null; };
  pad.leeren = () => { ctx.clearRect(0, 0, B, H); pad.geaendert = true; pad.leer = true; };
  const zeichnen = async blob => {
    const bmp = await createImageBitmap(blob);
    const f = Math.min((B - 20) / bmp.width, (H - 20) / bmp.height), w = bmp.width * f, h = bmp.height * f;
    ctx.clearRect(0, 0, B, H);
    ctx.drawImage(bmp, (B - w) / 2, (H - h) / 2, w, h);
    bmp.close?.();
  };
  // Gespeicherte Unterschrift anzeigen (gilt nicht als Änderung)
  pad.vorlage = async blob => { if (pad.geaendert) return; await zeichnen(blob); pad.leer = false; };
  // Foto oder Scan: hellen Papierhintergrund durchsichtig machen, Schrift behalten
  pad.bild = async (blob, freistellen) => {
    await zeichnen(blob);
    if (freistellen) {
      const img = ctx.getImageData(0, 0, B, H), d = img.data, hell = [];
      for (let i = 0; i < d.length; i += 4) if (d[i + 3]) hell.push(0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]);
      hell.sort((a, b) => a - b);
      const papier = hell[Math.floor(hell.length * 0.9)] || 255, grenze = papier * 0.72;
      for (let i = 0; i < d.length; i += 4) {
        const l = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
        d[i + 3] = l >= grenze ? 0 : Math.min(d[i + 3], Math.round(255 * Math.min(1, (grenze - l) / (grenze * 0.35))));
      }
      ctx.putImageData(img, 0, 0);
    }
    pad.geaendert = true; pad.leer = false;
  };
  pad.export = async () => {
    if (pad.leer) return null;
    const d = ctx.getImageData(0, 0, B, H).data;
    let x0 = B, y0 = H, x1 = -1, y1 = -1;
    for (let y = 0; y < H; y++) for (let x = 0; x < B; x++) if (d[(y * B + x) * 4 + 3] > 24) {
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
    if (x1 < 0) return null;
    const r = 6; x0 = Math.max(0, x0 - r); y0 = Math.max(0, y0 - r); x1 = Math.min(B - 1, x1 + r); y1 = Math.min(H - 1, y1 + r);
    const c = document.createElement('canvas');
    c.width = x1 - x0 + 1; c.height = y1 - y0 + 1;
    c.getContext('2d').drawImage(canvas, x0, y0, c.width, c.height, 0, 0, c.width, c.height);
    return new Promise(res => c.toBlob(res, 'image/png'));
  };
  return pad;
}

function nutzerMenue() {
  const ich = aktuellerNutzer();
  if (!ich || !entsperrt()) return;
  auswahlDialog(`Angemeldet: ${ich.name}`, 'Auf diesem Gerät arbeitest du als dieser Nutzer. Neue Prüfprotokolle bekommen deinen Namen und deine Unterschrift.', [
    { wert: 'profil', label: 'Mein Profil & Unterschrift', klasse: 'primary' },
    { wert: 'wechseln', label: 'Nutzer wechseln' },
    { wert: 'verwalten', label: 'Alle Nutzer' },
    { wert: 'abbrechen', label: 'Schließen' }]).then(w => {
    if (!entsperrt()) return;
    if (w === 'profil') nutzerBearbeiten(ich);
    else if (w === 'wechseln') { localStorage.removeItem(NKEY); render(); }
    else if (w === 'verwalten') nutzerVerwalten();
  });
}
function nutzerVerwalten() {
  const ich = aktuellerNutzer();
  dlg.innerHTML = `<h2>Nutzer</h2>
    <p class="sub">Alle Nutzer sehen alle Kunden. Ein Profil ändern kann nur, wer die PIN dieses Nutzers kennt – oder mit dem App-Passwort eine neue PIN festlegt.</p>
    <div class="list">${nutzerListe().map(n => `<div class="row"><div class="main">
        <div class="title">${esc(n.name)}${n === ich ? ' (du)' : ''}</div>
        <div class="sub">${db.kunden.filter(k => k.zustaendig === n.id).length} Kunden · ${n.unterschrift ? 'Unterschrift hinterlegt' : 'keine Unterschrift'}</div></div>
      <div class="actions"><button class="small" data-bearb="${esc(n.id)}">Bearbeiten</button>
        <button class="small danger" data-entf="${esc(n.id)}">Entfernen</button></div></div>`).join('')}</div>
    <div class="dlg-actions"><button data-close>Schließen</button><button class="primary" data-neu>+ Nutzer</button></div>`;
  const finde = id => nutzerListe().find(n => n.id === id);
  dlg.querySelector('[data-close]').onclick = () => dlg.close();
  dlg.querySelector('[data-neu]').onclick = () => nutzerForm();
  dlg.querySelectorAll('[data-bearb]').forEach(b => b.onclick = () => nutzerBearbeiten(finde(b.dataset.bearb)));
  dlg.querySelectorAll('[data-entf]').forEach(b => b.onclick = async () => {
    const n = finde(b.dataset.entf);
    dlg.close();
    if (!n || !confirm(`Nutzer „${n.name}“ entfernen?\n\nSeine Kunden bleiben erhalten und sind danach niemandem zugeordnet. ` +
      'Bereits erstellte Protokolle behalten seinen Namen.')) return;
    if (!await appPasswortBestaetigen(`Nutzer „${n.name}“ entfernen: Bitte zur Bestätigung das App-Passwort eingeben.`) || !entsperrt()) return;
    const m = nutzerListe().find(x => x.id === n.id);
    if (!m) return;
    db.nutzer = nutzerListe().filter(x => x !== m);
    db.kunden.forEach(k => { if (k.zustaendig === m.id) k.zustaendig = ''; });
    if (localStorage.getItem(NKEY) === m.id) localStorage.removeItem(NKEY);
    speichern(); render();
    if (m.unterschrift) dateienEntfernen([m.unterschrift]);
  });
  dlg.classList.add('breit');
  dlg.showModal();
}

/* ---------- Ansichten ---------- */
function viewKunden() {
  const alle = kundenAnsicht() === 'alle', liste = sichtbareKunden(), ich = aktuellerNutzer();
  const leer = !db.kunden.length ? 'Noch kein Kunde angelegt.<br>Lege mit „+ Kunde“ den ersten an.'
    : 'Dir sind noch keine Kunden zugeordnet.<br>Unter „Alle Kunden“ siehst du die Kunden deiner Kollegen.';
  app.innerHTML = `
    <div class="head"><h1>Kunden</h1><button class="primary" data-act="kunde-neu">+ Kunde</button>
      <div class="umschalter"><span role="group" aria-label="Kunden anzeigen">
        <button class="${alle ? '' : 'aktiv'}" data-act="ansicht" data-id="meine" aria-pressed="${!alle}">Meine Kunden</button>
        <button class="${alle ? 'aktiv' : ''}" data-act="ansicht" data-id="alle" aria-pressed="${alle}">Alle Kunden</button>
      </span></div></div>
    ${db.kunden.length ? suchLeiste('🔍 Kunde, Verteilung, Maschine …') : ''}
    <div id="treffer"></div>
    <div class="foot">
      <button class="small" data-act="nutzer-verwalten">Nutzer verwalten</button>
      <button class="small" data-act="vorlagen">Prüfprotokolle: Vorlagen &amp; Messgerät</button>
      <button class="small" data-act="kunde-import">Kunde aus Importdatei hinzufügen</button>
      <button class="small" data-act="export">Datensicherung exportieren</button>
      <button class="small" data-act="import">Sicherung importieren</button>
      <span>🔒 Alle Daten sind mit deinem App-Passwort verschlüsselt – auf diesem Gerät und in Google Drive.
        Die App sperrt sich nach ${SPERRE_MINUTEN} Minuten ohne Bedienung.</span>
      <span class="urheber">${URHEBER}</span>
    </div>`;
  trefferAnzeigen = () => sucheAktiv() ? kundenSuche(alle) : `
    <div class="list">${liste.length ? liste.map(k => `
      <div class="row">
        <a class="main" href="#/k/${k.id}">
          <div class="title">${esc(k.name)}</div>
          <div class="sub">${esc(k.ort || '')}${k.ort ? ' · ' : ''}${k.gebaeude.length} Gebäudeteil${k.gebaeude.length === 1 ? '' : 'e'}${
            k.zustaendig !== ich.id ? ' · Zuständig: ' + esc(nutzerName(k.zustaendig) || 'niemand') : ''}</div>
          ${badges(alleItems(k))}
        </a>
        <div class="actions">
          <button class="small" data-act="kunde-edit" data-id="${k.id}">Bearbeiten</button>
          <button class="small danger" data-act="kunde-del" data-id="${k.id}">Löschen</button>
        </div>
      </div>`).join('') : `<div class="empty">${leer}</div>`}
    </div>`;
  trefferZeigen();
}
// Suche über alle sichtbaren Kunden: passende Kunden und passende Bauteile aller Arten
function kundenSuche(alle) {
  const w = suchWoerter();
  const finden = kunden => ({
    kunden: !suche.filter && w.length ? kunden.filter(k => passtText(w, k.name, k.ort)) : [],
    items: trefferSortieren(kunden.flatMap(k => k.gebaeude.flatMap(g =>
      g.items.filter(it => itemPasst(k, g, it, w)).map(it => ({ k, g, it }))))),
  });
  const t = finden(sichtbareKunden());
  // In „Meine Kunden“ auf weitere Treffer bei den Kollegen hinweisen
  let mehr = 0;
  if (!alle) { const rest = finden(db.kunden.filter(k => !sichtbareKunden().includes(k))); mehr = rest.kunden.length + rest.items.length; }
  const n = t.kunden.length + t.items.length;
  return `${trefferZahl(n)}
    <div class="list">${t.kunden.map(k => `
      <div class="row"><a class="main" href="#/k/${k.id}">
        <div class="title">👤 ${esc(k.name)}</div>
        <div class="sub">Kunde${k.ort ? ' · ' + esc(k.ort) : ''}</div>
        ${badges(alleItems(k))}
      </a></div>`).join('')}
      ${t.items.map(x => itemRow(x.k, x.g, x.it, true, true)).join('')}
      ${n ? '' : '<div class="empty">Nichts gefunden.</div>'}
    </div>
    ${mehr ? `<p class="trefferinfo">Weitere ${mehr} Treffer bei den Kunden deiner Kollegen – umschalten auf <button class="link" data-act="ansicht" data-id="alle">Alle Kunden</button>.</p>` : ''}`;
}

function viewKunde(k) {
  app.innerHTML = `
    <div class="head"><h1>${esc(k.name)}</h1><button class="primary" data-act="geb-neu">+ Gebäudeteil</button>
      <p>${esc(k.ort || '')}${k.ort ? ' · ' : ''}Übersicht der Gebäudeteile</p></div>
    <div class="list">${k.gebaeude.length ? k.gebaeude.map(g => `
      <div class="row">
        <a class="main" href="#/k/${k.id}/g/${g.id}">
          <div class="title">${esc(g.name)}</div>
          <div class="sub">${KATS.map(kt => `${g.items.filter(i => i.typ === kt.id).length} ${kt.name}`).join(' · ')}</div>
          ${badges(g.items)}
        </a>
        <div class="actions">
          <button class="small" data-act="geb-edit" data-id="${g.id}">Bearbeiten</button>
          <button class="small danger" data-act="geb-del" data-id="${g.id}">Löschen</button>
        </div>
      </div>`).join('') : '<div class="empty">Noch kein Gebäudeteil angelegt.</div>'}
    </div>`;
}

function viewGebaeude(k, g) {
  app.innerHTML = `
    <div class="head"><h1>${esc(g.name)}</h1><p>${esc(k.name)} · Was soll geprüft werden?</p></div>
    <div class="grid4">${KATS.map(kt => {
      const items = g.items.filter(i => i.typ === kt.id);
      return `<a class="tile" href="#/k/${k.id}/g/${g.id}/${kt.id}">
        <div class="icon">${kt.icon}</div>
        <div class="count">${items.length}</div>
        <div class="title">${kt.name}</div>
        ${badges(items)}
      </a>`;
    }).join('')}</div>`;
}

function viewItems(k, g, kt) {
  const items = g.items.filter(i => i.typ === kt.id);
  app.innerHTML = `
    <div class="head"><h1>${kt.icon} ${kt.name}</h1><button class="primary" data-act="item-neu">+ ${kt.einzahl}</button>
      <p>${esc(k.name)} · ${esc(g.name)}</p></div>
    ${items.length ? suchLeiste(`${kt.name} durchsuchen …`) : ''}
    <div id="treffer"></div>`;
  trefferAnzeigen = () => {
    if (!items.length) return `<div class="list"><div class="empty">Noch keine ${kt.name} in diesem Gebäudeteil.</div></div>`;
    const t = sucheAktiv() ? trefferSortieren(items.filter(it => itemPasst(k, g, it)).map(it => ({ it }))).map(x => x.it) : items;
    return `${sucheAktiv() ? trefferZahl(t.length) : ''}<div class="list">${t.length ? t.map(it => itemRow(k, g, it, false)).join('')
      : '<div class="empty">Nichts gefunden.</div>'}</div>`;
  };
  trefferZeigen();
}

function itemRow(k, g, it, mitPfad, mitArt) {
  const s = status(it), f = faellig(it), kt = mitArt && KATS.find(x => x.id === it.typ);
  return `<div class="row">
    <a class="main" href="#/k/${k.id}/g/${g.id}/${it.typ}/${it.id}">
      <div class="title">${kt ? kt.icon + ' ' : ''}${esc(it.name)}</div>
      ${mitPfad ? `<div class="sub">${esc(k.name)} · ${esc(g.name)}</div>` : ''}
      <div class="sub">${it.standort ? esc(it.standort) + ' · ' : ''}Letzte Prüfung: ${datum(it.letztePruefung)}${f ? ' · Nächste: ' + datumDE(f) : ''}</div>
      <div class="badges"><span class="badge ${STATUS[s][0]}">${STATUS[s][1]}</span></div>
    </a>
    ${mitPfad ? '' : `<div class="actions">
      <button class="small" data-act="item-edit" data-id="${it.id}">Bearbeiten</button>
      <button class="small danger" data-act="item-del" data-id="${it.id}">Löschen</button>
    </div>`}
  </div>`;
}

// Alle Bauteile einer Kategorie – für einen Kunden oder über alle Kunden
function viewListe(kunde, kt) {
  const alle = (kunde ? [kunde] : sichtbareKunden()).flatMap(k => k.gebaeude.flatMap(g =>
    g.items.filter(i => i.typ === kt.id).map(it => ({ k, g, it }))));
  const wessen = kundenAnsicht() === 'alle' ? 'Alle Kunden' : 'Meine Kunden';
  app.innerHTML = `
    <div class="head"><h1>${kt.icon} Alle ${kt.name}</h1>
      <p>${kunde ? esc(kunde.name) + ' · alle Gebäudeteile' : wessen + ' und Gebäudeteile'} · ${alle.length} Einträge</p></div>
    ${alle.length ? suchLeiste(`${kt.name} durchsuchen …`) : ''}
    <div id="treffer"></div>`;
  trefferAnzeigen = () => {
    if (!alle.length) return `<div class="list"><div class="empty">Keine ${kt.name} vorhanden.</div></div>`;
    const w = suchWoerter(), t = sucheAktiv() ? trefferSortieren(alle.filter(x => itemPasst(x.k, x.g, x.it, w))) : alle;
    return `${sucheAktiv() ? trefferZahl(t.length) : ''}<div class="list">${t.length ? t.map(x => itemRow(x.k, x.g, x.it, true)).join('')
      : '<div class="empty">Nichts gefunden.</div>'}</div>`;
  };
  trefferZeigen();
}

// Statusanzeige eines einzelnen Bauteils
function viewItem(k, g, kt, it) {
  const s = status(it), f = faellig(it), m = it.maengel || [];
  const offen = m.filter(x => !x.behoben).length;
  let rest = 'Noch keine Prüfung eingetragen';
  if (f) {
    const t = Math.ceil((f - new Date()) / 864e5);
    rest = t < 0 ? `seit ${-t} Tag${t === -1 ? '' : 'en'} überfällig` : t === 0 ? 'heute fällig' : `in ${t} Tag${t === 1 ? '' : 'en'}`;
  }
  app.innerHTML = `
    <div class="head"><h1>${kt.icon} ${esc(it.name)}</h1>
      <div class="actions">
        <button data-act="qr-zeigen">QR-Code</button>
        <button data-act="item-edit" data-id="${it.id}">Bearbeiten</button>
        <button class="danger" data-act="item-del" data-id="${it.id}">Löschen</button>
      </div>
      <p>${esc(k.name)} · ${esc(g.name)}${it.standort ? ' · ' + esc(it.standort) : ''}</p></div>
    <div class="cards">
      <div class="card"><div class="label">Status</div>
        <div class="badges"><span class="badge ${STATUS[s][0]}">${STATUS[s][1]}</span></div>
        <div class="sub" style="margin-top:6px">${offen} offene${offen === 1 ? 'r' : ''} M${offen === 1 ? 'angel' : 'ängel'}</div></div>
      <div class="card"><div class="label">Letzte Prüfung</div>
        <div class="big">${datum(it.letztePruefung)}</div>
        <div class="sub">Intervall: ${esc(it.intervall)} Monate</div></div>
      <div class="card"><div class="label">Nächste Prüfung</div>
        <div class="big">${f ? datumDE(f) : '–'}</div>
        <div class="sub">${rest}</div></div>
    </div>
    ${it.bemerkung ? `<div class="card" style="margin-bottom:22px"><div class="label">Bemerkung</div>${esc(it.bemerkung)}</div>` : ''}
    <div class="head"><h2 class="sec">Prüfprotokolle</h2><button class="primary" data-act="prot-neu">+ Prüfprotokoll</button></div>
    <div class="list" style="margin-bottom:28px">${(it.protokolle || []).length ? [...it.protokolle].sort((a, b) => (b.datum || '').localeCompare(a.datum || '')).map(x => {
      const art = protArt(x.art);
      return `<div class="row">
        <a class="main" href="#/k/${k.id}/g/${g.id}/${kt.id}/${it.id}/p/${esc(x.id)}">
          <div class="title">${esc(art.name)} vom ${datum(x.datum)}</div>
          <div class="sub">${esc(protInfo(x))}${x.pruefer ? ' · Prüfer: ' + esc(x.pruefer) : ''}</div>
        </a>
        <div class="actions">
          <button class="small" data-act="prot-word" data-id="${esc(x.id)}">Word-Datei</button>
          <button class="small danger" data-act="prot-del" data-id="${esc(x.id)}">Löschen</button>
        </div>
      </div>`;
    }).join('') : '<div class="empty">Noch kein Prüfprotokoll. Mit „+ Prüfprotokoll“ erfasst du die Messwerte direkt hier.</div>'}
    </div>
    <div class="head"><h2 class="sec">Mängelliste</h2><button class="primary" data-act="mangel-neu">+ Mangel</button></div>
    <div class="list">${m.length ? m.map(x => `
      <div class="row ${x.behoben ? 'erledigt' : ''}">
        <div class="main">
          <div class="title">${esc(x.text)}</div>
          <div class="sub">Festgestellt: ${datum(x.datum)}${x.behoben ? ' · Behoben: ' + datum(x.behobenAm) : ''}</div>
          <div class="badges"><span class="badge ${x.behoben ? 'b-ok' : 'b-bad'}">${x.behoben ? 'Behoben' : 'Offen'}</span></div>
          <div class="fotos">${(x.fotos || []).map(f => `<button class="thumb" title="Foto ansehen" data-act="foto-zeigen" data-id="${esc(f.id)}" data-mangel="${esc(x.id)}"><img data-file="${esc(f.id)}" alt="Foto zum Mangel"></button>`).join('')}</div>
        </div>
        <div class="actions">
          <button class="small" data-act="foto-neu" data-id="${esc(x.id)}">+ Foto</button>
          <button class="small" data-act="mangel-toggle" data-id="${esc(x.id)}">${x.behoben ? 'Wieder öffnen' : 'Als behoben markieren'}</button>
          <button class="small danger" data-act="mangel-del" data-id="${esc(x.id)}">Löschen</button>
        </div>
      </div>`).join('') : '<div class="empty">Keine Mängel erfasst.</div>'}
    </div>
    <div class="head abstand"><h2 class="sec">Dokumente</h2><button data-act="dok-scan">📷 Scannen</button><button class="primary" data-act="dok-neu">+ Dokument</button></div>
    <div class="list">${(it.dokumente || []).length ? [...it.dokumente]
      .sort((a, b) => DOKARTEN.findIndex(x => x.id === a.art) - DOKARTEN.findIndex(x => x.id === b.art))
      .map(d => `
      <div class="row">
        <div class="main">
          <div class="title">${esc(d.name)}</div>
          <div class="sub">${esc(d.datei)} · hinzugefügt ${datum(d.datum)}</div>
          <div class="badges"><span class="badge b-open">${dokArt(d.art, kt)}</span></div>
        </div>
        <div class="actions">
          <button class="small" data-act="dok-open" data-id="${esc(d.id)}">Öffnen</button>
          <button class="small danger" data-act="dok-del" data-id="${esc(d.id)}">Löschen</button>
        </div>
      </div>`).join('') : '<div class="empty">Noch keine Dokumente hinterlegt.<br>Pläne, Anleitungen und Prüfberichte kannst du hier ablegen –<br>alte Papierpläne einfach mit „📷 Scannen“ abfotografieren.</div>'}
    </div>`;
  ladeBilder(app);
}

/* ---------- Dialog ---------- */
const dlg = document.getElementById('dlg');
function formular(titel, felder, onSave, knopfText = 'Speichern') {
  dlg.innerHTML = `<form method="dialog"><h2>${esc(titel)}</h2>${felder}
    <div class="fehlertext" data-fehler></div>
    <div class="dlg-actions"><button type="button" data-close>Abbrechen</button><button class="primary" type="submit">${esc(knopfText)}</button></div></form>`;
  const form = dlg.querySelector('form');
  dlg.querySelector('[data-close]').onclick = () => dlg.close();
  form.onsubmit = async e => {
    e.preventDefault();
    const knopf = form.querySelector('[type=submit]');
    knopf.disabled = true;
    try {
      // Dateifelder nicht in die Daten übernehmen – die holt sich onSave direkt aus dem Formular
      const d = Object.fromEntries([...new FormData(form)].filter(([, v]) => typeof v === 'string'));
      const ergebnis = await onSave(d, form);
      if (ergebnis !== 'ohneSpeichern' && entsperrt()) speichern();
      dlg.close(); render();
    } catch (err) {
      knopf.disabled = false;
      form.querySelector('[data-fehler]').textContent = err.nachricht || 'Speichern fehlgeschlagen. Möglicherweise ist der Speicher des Browsers voll.';
    }
  };
  dlg.classList.remove('breit');
  dlg.showModal();
}
const feld = (label, name, wert = '', extra = '') =>
  `<label>${label}<input name="${name}" value="${esc(wert)}" ${extra}></label>`;
const meldung = text => Object.assign(new Error(text), { nachricht: text });

function kundeForm(k) {
  formular(k ? 'Kunde bearbeiten' : 'Neuer Kunde',
    feld('Name', 'name', k?.name, 'required autofocus') + feld('Ort / Adresse', 'ort', k?.ort) +
    `<label>Zuständig<select name="zustaendig"><option value="">– niemand –</option>${nutzerOptionen(k ? k.zustaendig : aktuellerNutzer()?.id)}</select></label>`,
    d => { if (k) Object.assign(k, d); else db.kunden.push({ id: uid(), gebaeude: [], ...d }); });
}
function gebForm(kunde, g) {
  formular(g ? 'Gebäudeteil bearbeiten' : 'Neuer Gebäudeteil',
    feld('Bezeichnung', 'name', g?.name, 'required autofocus placeholder="z. B. Halle 1"'),
    d => { if (g) Object.assign(g, d); else kunde.gebaeude.push({ id: uid(), items: [], ...d }); });
}
function itemForm(geb, kt, it) {
  const nr = geb.items.filter(i => i.typ === kt.id).length + 1;
  formular(it ? `${kt.einzahl} bearbeiten` : `${kt.einzahl} hinzufügen`,
    feld('Bezeichnung', 'name', it?.name ?? `${kt.einzahl} ${nr}`, 'required autofocus') +
    feld('Standort / Raum', 'standort', it?.standort) +
    `<div class="two">${feld('Letzte Prüfung', 'letztePruefung', it?.letztePruefung, 'type="date"')}
      ${feld('Prüfintervall (Monate)', 'intervall', it?.intervall ?? kt.intervall, 'type="number" min="1" max="120" required')}</div>
    <label>Bemerkung<textarea name="bemerkung">${esc(it?.bemerkung)}</textarea></label>`,
    d => { if (it) Object.assign(it, d); else geb.items.push({ id: uid(), typ: kt.id, maengel: [], ...d }); });
}
function mangelForm(it) {
  formular('Mangel erfassen',
    `<label>Beschreibung<textarea name="text" required autofocus></textarea></label>` +
    feld('Festgestellt am', 'datum', heute(), 'type="date" required') +
    `<label>Fotos (optional)<input type="file" name="fotos" accept="image/*" multiple></label>`,
    async (d, form) => {
      const fotos = await fotosSpeichern(form.querySelector('[name=fotos]').files);
      (it.maengel ||= []).push({ id: uid(), behoben: false, fotos, ...d });
    });
}
function dokForm(it, kt) {
  formular('Dokument hinzufügen',
    `<label>Art<select name="art">${DOKARTEN.map(a => `<option value="${a.id}">${dokArt(a.id, kt)}</option>`).join('')}</select></label>
     <label>Datei (PDF, Bild …)<input type="file" name="datei" required></label>` +
    feld('Bezeichnung (optional)', 'name', '', 'placeholder="sonst der Dateiname"'),
    async (d, form) => {
      const f = form.querySelector('[name=datei]').files[0], id = uid();
      await dateiPut(id, f);
      (it.dokumente ||= []).push({ id, art: d.art, name: d.name.trim() || f.name, datei: f.name, typ: f.type || '', datum: heute() });
    });
}
// Nur Formate, die keinen Programmcode ausführen können, werden im Browser angezeigt; alles andere wird heruntergeladen
const SICHER_ANZEIGEN = /^(application\/pdf|image\/(png|jpeg|gif|webp)|text\/plain)$/;
async function dokOeffnen(id) {
  const f = dateiEintraege(db).find(x => x.id === id);
  const anzeigen = SICHER_ANZEIGEN.test(typRaten(f || {}));
  const w = anzeigen ? window.open('', '_blank') : null;   // sofort öffnen, sonst blockt der Popup-Schutz
  const blob = await dateiHolen(id);
  if (!blob) { w?.close(); return alert('Die Datei ist auf diesem Gerät nicht vorhanden. Melde dich bei Google Drive an, um sie zu laden.'); }
  if (anzeigen && SICHER_ANZEIGEN.test(blob.type)) {
    const url = URL.createObjectURL(blob);
    if (w) w.location = url; else location.href = url;
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } else {
    w?.close();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([blob], { type: 'application/octet-stream' }));
    a.download = f?.datei || 'dokument';
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }
}
/* ---------- Scanner: Papierpläne abfotografieren, begradigen und als PDF ablegen ---------- */
// Alles passiert auf dem Gerät: Blattränder finden, Perspektive entzerren, Hintergrund aufhellen, PDF bauen.
const SCAN_MAX_QUELLE = 3000, SCAN_MAX_SEITE = 2480, SCAN_KLEIN = 320;
const SCAN_MODI = [{ id: 'farbe', name: 'Scan (farbig)' }, { id: 'sw', name: 'Scan (schwarz-weiß)' }, { id: 'original', name: 'Foto (unverändert)' }];
const scanCanvas = (w, h) => Object.assign(document.createElement('canvas'), { width: w, height: h });
const scanFrei = (...c) => c.forEach(x => { if (x) x.width = x.height = 0; });   // Speicher sofort freigeben (wichtig auf iPhones)
const scanBlob = (c, q) => new Promise((res, rej) => c.toBlob(b => b ? res(b) : rej(meldung('Das Bild konnte nicht umgewandelt werden.')), 'image/jpeg', q));
const scanPause = () => new Promise(r => setTimeout(r, 30));   // dem Browser Zeit zum Anzeigen geben

async function scanLaden(quelle, max = SCAN_MAX_QUELLE) {
  const bmp = await createImageBitmap(quelle);
  const f = Math.min(1, max / Math.max(bmp.width, bmp.height));
  const c = scanCanvas(Math.max(1, Math.round(bmp.width * f)), Math.max(1, Math.round(bmp.height * f)));
  const x = c.getContext('2d'); x.imageSmoothingQuality = 'high'; x.drawImage(bmp, 0, 0, c.width, c.height);
  bmp.close?.();
  return c;
}
function scanDrehen(c) {   // 90° im Uhrzeigersinn
  const r = scanCanvas(c.height, c.width), x = r.getContext('2d');
  x.translate(r.width, 0); x.rotate(Math.PI / 2); x.drawImage(c, 0, 0);
  return r;
}
function scanVerkleinern(c, max) {
  const f = Math.min(1, max / Math.max(c.width, c.height));
  const k = scanCanvas(Math.max(1, Math.round(c.width * f)), Math.max(1, Math.round(c.height * f))), x = k.getContext('2d');
  x.imageSmoothingQuality = 'high'; x.drawImage(c, 0, 0, k.width, k.height);
  return k;
}
const scanGanz = c => { const r = Math.round(Math.min(c.width, c.height) * 0.03); return [[r, r], [c.width - r, r], [c.width - r, c.height - r], [r, c.height - r]]; };

// Helles Blatt vor dunklerem Hintergrund suchen; Ergebnis: Ecken oben links, oben rechts, unten rechts, unten links
function scanEckenFinden(c) {
  const k = scanVerkleinern(c, 360), w = k.width, h = k.height, n = w * h;
  const d = k.getContext('2d', { willReadFrequently: true }).getImageData(0, 0, w, h).data;
  scanFrei(k);
  const L = new Uint8Array(n), hist = new Uint32Array(256);
  for (let i = 0; i < n; i++) { const v = (d[4 * i] * 77 + d[4 * i + 1] * 150 + d[4 * i + 2] * 29) >> 8; L[i] = v; hist[v]++; }
  let summe = 0; for (let t = 0; t < 256; t++) summe += t * hist[t];
  let sB = 0, wB = 0, best = -1, schwelle = 128;   // Otsu: beste Trennung hell/dunkel
  for (let t = 0; t < 256; t++) {
    wB += hist[t]; if (!wB) continue;
    const wF = n - wB; if (!wF) break;
    sB += t * hist[t];
    const v = wB * wF * (sB / wB - (summe - sB) / wF) ** 2;
    if (v > best) { best = v; schwelle = t; }
  }
  // Startpunkt: heller Punkt möglichst nah an der Bildmitte
  let start = -1;
  for (let r = 0; r <= Math.min(w, h) / 3 && start < 0; r += 4)
    for (const [dx, dy] of [[0, 0], [r, 0], [-r, 0], [0, r], [0, -r], [r, r], [-r, -r], [r, -r], [-r, r]]) {
      const x = (w >> 1) + dx, y = (h >> 1) + dy;
      if (x >= 0 && y >= 0 && x < w && y < h && L[y * w + x] > schwelle) { start = y * w + x; break; }
    }
  if (start < 0) return null;
  const gesehen = new Uint8Array(n), schlange = new Int32Array(n);
  let kopf = 0, ende = 0, anzahl = 0;
  const ecke = [[0, 0, Infinity], [0, 0, -Infinity], [0, 0, -Infinity], [0, 0, Infinity]];   // min x+y, max x−y, max x+y, min x−y
  schlange[ende++] = start; gesehen[start] = 1;
  while (kopf < ende) {
    const i = schlange[kopf++], x = i % w, y = (i / w) | 0;
    anzahl++;
    const s = x + y, t = x - y;
    if (s < ecke[0][2]) ecke[0] = [x, y, s];
    if (t > ecke[1][2]) ecke[1] = [x, y, t];
    if (s > ecke[2][2]) ecke[2] = [x, y, s];
    if (t < ecke[3][2]) ecke[3] = [x, y, t];
    if (x > 0 && !gesehen[i - 1] && L[i - 1] > schwelle) { gesehen[i - 1] = 1; schlange[ende++] = i - 1; }
    if (x < w - 1 && !gesehen[i + 1] && L[i + 1] > schwelle) { gesehen[i + 1] = 1; schlange[ende++] = i + 1; }
    if (y > 0 && !gesehen[i - w] && L[i - w] > schwelle) { gesehen[i - w] = 1; schlange[ende++] = i - w; }
    if (y < h - 1 && !gesehen[i + w] && L[i + w] > schwelle) { gesehen[i + w] = 1; schlange[ende++] = i + w; }
  }
  const p = ecke.map(([x, y]) => [x + 0.5, y + 0.5]);
  let flaeche = 0;
  for (let i = 0; i < 4; i++) { const [a, b] = p[i], [c2, d2] = p[(i + 1) % 4]; flaeche += a * d2 - c2 * b; }
  if (anzahl < n * 0.08 || Math.abs(flaeche) / 2 < n * 0.12) return null;
  // minimal nach innen, damit kein Streifen vom Untergrund am Blattrand bleibt
  const f = c.width / w, mx = p.reduce((s, q) => s + q[0], 0) / 4, my = p.reduce((s, q) => s + q[1], 0) / 4;
  return p.map(([x, y]) => [x + (mx - x) * 0.015, y + (my - y) * 0.015])
    .map(([x, y]) => [Math.min(c.width, Math.max(0, x * f)), Math.min(c.height, Math.max(0, y * f))]);
}

// Projektive Abbildung von 4 Punkten auf 4 Punkte (h0…h7)
function homographie(von, nach) {
  const A = [], b = [];
  for (let i = 0; i < 4; i++) {
    const [x, y] = von[i], [u, v] = nach[i];
    A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]); b.push(u);
    A.push([0, 0, 0, x, y, 1, -v * x, -v * y]); b.push(v);
  }
  for (let s = 0; s < 8; s++) {
    let p = s;
    for (let r = s + 1; r < 8; r++) if (Math.abs(A[r][s]) > Math.abs(A[p][s])) p = r;
    [A[s], A[p]] = [A[p], A[s]]; [b[s], b[p]] = [b[p], b[s]];
    if (Math.abs(A[s][s]) < 1e-9) return null;
    for (let r = 0; r < 8; r++) {
      if (r === s) continue;
      const f = A[r][s] / A[s][s];
      if (!f) continue;
      for (let k = s; k < 8; k++) A[r][k] -= f * A[s][k];
      b[r] -= f * b[s];
    }
  }
  return b.map((v, i) => v / A[i][i]);
}
function scanEntzerren(quelle, ecken) {
  const [ol, or, ur, ul] = ecken, lang = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1]);
  let bw = Math.max(lang(ol, or), lang(ul, ur)), bh = Math.max(lang(ol, ul), lang(or, ur));
  if (bw < 20 || bh < 20) throw meldung('Die Ecken liegen zu dicht beieinander.');
  const v = Math.max(bw, bh) / Math.min(bw, bh);
  if (Math.abs(v - Math.SQRT2) < 0.12) { if (bw > bh) bw = bh * Math.SQRT2; else bh = bw * Math.SQRT2; }   // DIN-A-Format einrasten
  const f = Math.min(SCAN_MAX_SEITE / Math.max(bw, bh), 1.6);
  const W = Math.round(bw * f), H = Math.round(bh * f);
  const h = homographie([[0, 0], [W, 0], [W, H], [0, H]], ecken);
  if (!h) throw meldung('Die Ecken ergeben kein gültiges Viereck.');
  const sw = quelle.width, sh = quelle.height;
  const q = quelle.getContext('2d', { willReadFrequently: true }).getImageData(0, 0, sw, sh).data;
  const ziel = scanCanvas(W, H), zx = ziel.getContext('2d'), bild = zx.createImageData(W, H), o = bild.data;
  const maxX = sw - 1.001, maxY = sh - 1.001;
  for (let y = 0, j = 0; y < H; y++) {
    const Y = y + 0.5;
    for (let x = 0; x < W; x++, j += 4) {
      const X = x + 0.5, z = h[6] * X + h[7] * Y + 1;
      let sx = (h[0] * X + h[1] * Y + h[2]) / z - 0.5, sy = (h[3] * X + h[4] * Y + h[5]) / z - 0.5;
      sx = sx < 0 ? 0 : sx > maxX ? maxX : sx; sy = sy < 0 ? 0 : sy > maxY ? maxY : sy;
      const x0 = sx | 0, y0 = sy | 0, fx = sx - x0, fy = sy - y0;
      const a = (y0 * sw + x0) * 4, b = a + 4, c = a + sw * 4, d = c + 4;
      const w00 = (1 - fx) * (1 - fy), w10 = fx * (1 - fy), w01 = (1 - fx) * fy, w11 = fx * fy;
      o[j] = q[a] * w00 + q[b] * w10 + q[c] * w01 + q[d] * w11;
      o[j + 1] = q[a + 1] * w00 + q[b + 1] * w10 + q[c + 1] * w01 + q[d + 1] * w11;
      o[j + 2] = q[a + 2] * w00 + q[b + 2] * w10 + q[c + 2] * w01 + q[d + 2] * w11;
      o[j + 3] = 255;
    }
  }
  zx.putImageData(bild, 0, 0);
  return ziel;
}

// Papier gleichmäßig weiß machen (Schatten, Vergilbung), Schrift und Linien kräftiger – farbig oder schwarz-weiß
function scanFiltern(c, modus) {
  const w = c.width, h = c.height, aus = scanCanvas(w, h), ax = aus.getContext('2d');
  ax.drawImage(c, 0, 0);
  if (modus === 'original') return aus;
  const img = ax.getImageData(0, 0, w, h), d = img.data;
  const kanaele = modus === 'sw' ? [-1] : [0, 1, 2];   // −1 = Helligkeit
  const wert = (j, k) => k < 0 ? (d[j] * 77 + d[j + 1] * 150 + d[j + 2] * 29) >> 8 : d[j + k];
  const zelle = Math.max(4, Math.ceil(Math.max(w, h) / 40)), gw = Math.ceil(w / zelle), gh = Math.ceil(h / zelle);
  // Papierhelligkeit je Feld: der hellste Teil (90 %) – Schrift und Linien zählen so nicht mit
  const gitter = kanaele.map(k => {
    const g = new Float32Array(gw * gh), hist = new Uint32Array(64);
    for (let gy = 0; gy < gh; gy++) for (let gx = 0; gx < gw; gx++) {
      hist.fill(0); let anz = 0;
      const y1 = Math.min(h, (gy + 1) * zelle), x1 = Math.min(w, (gx + 1) * zelle);
      for (let y = gy * zelle; y < y1; y += 2) for (let x = gx * zelle; x < x1; x += 2) { hist[wert((y * w + x) * 4, k) >> 2]++; anz++; }
      let summe = 0, s = 0;
      for (; s < 63; s++) { summe += hist[s]; if (summe >= anz * 0.9) break; }
      g[gy * gw + gx] = s * 4 + 2;
    }
    // große dunkle Flächen nicht für Papier halten: Maximum der Nachbarn, dann glätten
    const nachbarn = (q, fn) => { const r = new Float32Array(q.length);
      for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) {
        const werte = [];
        for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) { const yy = y + dy, xx = x + dx; if (yy >= 0 && xx >= 0 && yy < gh && xx < gw) werte.push(q[yy * gw + xx]); }
        r[y * gw + x] = fn(werte);
      } return r; };
    return nachbarn(nachbarn(g, v => Math.max(...v)), v => v.reduce((a, b) => a + b, 0) / v.length);
  });
  const staerke = modus === 'sw' ? 1.9 : 1.5, weiss = modus === 'sw' ? 228 : 238;
  for (let y = 0; y < h; y++) {
    let gyf = (y + 0.5) / zelle - 0.5; gyf = gyf < 0 ? 0 : gyf > gh - 1 ? gh - 1 : gyf;
    const y0 = gyf | 0, y1 = Math.min(y0 + 1, gh - 1), fy = gyf - y0;
    for (let x = 0; x < w; x++) {
      let gxf = (x + 0.5) / zelle - 0.5; gxf = gxf < 0 ? 0 : gxf > gw - 1 ? gw - 1 : gxf;
      const x0 = gxf | 0, x1 = Math.min(x0 + 1, gw - 1), fx = gxf - x0, j = (y * w + x) * 4;
      kanaele.forEach((k, n) => {
        const g = gitter[n];
        const hg = (g[y0 * gw + x0] * (1 - fx) + g[y0 * gw + x1] * fx) * (1 - fy) + (g[y1 * gw + x0] * (1 - fx) + g[y1 * gw + x1] * fx) * fy;
        let v = wert(j, k) * 255 / (hg > 50 ? hg : 50);
        v = 255 - (255 - (v > 255 ? 255 : v)) * staerke;
        v = v > weiss ? 255 : v < 0 ? 0 : v;
        if (k < 0) d[j] = d[j + 1] = d[j + 2] = v; else d[j + k] = v;
      });
    }
  }
  ax.putImageData(img, 0, 0);
  return aus;
}

/* --- PDF aus JPEG-Bildern: eine Seite je Bild, lange Seite 297 mm --- */
function jpegInfo(b) {
  for (let i = 2; i + 9 < b.length;) {
    if (b[i] !== 0xFF) { i++; continue; }
    const m = b[i + 1];
    if (m === 0xD8 || m === 0x01 || (m >= 0xD0 && m <= 0xD7) || m === 0xFF) { i += m === 0xFF ? 1 : 2; continue; }
    if (m >= 0xC0 && m <= 0xCF && m !== 0xC4 && m !== 0xC8 && m !== 0xCC) return { h: (b[i + 5] << 8) | b[i + 6], w: (b[i + 7] << 8) | b[i + 8], k: b[i + 9] };
    i += 2 + ((b[i + 2] << 8) | b[i + 3]);
  }
  return null;
}
function pdfAusBildern(bilder, titel) {
  const teile = [], lage = []; let pos = 0;
  const dazu = x => { const b = typeof x === 'string' ? te.encode(x) : x; teile.push(b); pos += b.length; };
  const objekt = (nr, inhalt) => { lage[nr] = pos; dazu(`${nr} 0 obj\n`); inhalt(); dazu('\nendobj\n'); };
  const utf16 = s => '<FEFF' + [...s].map(z => { const c = z.codePointAt(0);
    if (c < 0x10000) return c.toString(16).padStart(4, '0');
    const v = c - 0x10000; return ((v >> 10) + 0xD800).toString(16) + ((v & 0x3FF) + 0xDC00).toString(16); }).join('').toUpperCase() + '>';
  const jetzt = new Date(), zwei = n => String(n).padStart(2, '0');
  const stempel = `D:${jetzt.getFullYear()}${zwei(jetzt.getMonth() + 1)}${zwei(jetzt.getDate())}${zwei(jetzt.getHours())}${zwei(jetzt.getMinutes())}${zwei(jetzt.getSeconds())}`;
  dazu('%PDF-1.4\n'); dazu(new Uint8Array([37, 226, 227, 207, 211, 10]));
  objekt(1, () => dazu('<< /Type /Catalog /Pages 2 0 R >>'));
  objekt(2, () => dazu(`<< /Type /Pages /Kids [${bilder.map((_, i) => `${4 + 3 * i} 0 R`).join(' ')}] /Count ${bilder.length} >>`));
  objekt(3, () => dazu(`<< /Title ${utf16(titel)} /Producer (DGUV-V3 Pruefungen) /CreationDate (${stempel}) >>`));
  bilder.forEach((b, i) => {
    const pw = b.w >= b.h ? 842 : Math.round(842 * b.w / b.h), ph = b.w >= b.h ? Math.round(842 * b.h / b.w) : 842;
    const farbe = b.k === 1 ? '/DeviceGray' : b.k === 4 ? '/DeviceCMYK' : '/DeviceRGB';
    const inhalt = `q ${pw} 0 0 ${ph} 0 0 cm /Bild Do Q`;
    objekt(4 + 3 * i, () => dazu(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pw} ${ph}] /Resources << /XObject << /Bild ${6 + 3 * i} 0 R >> >> /Contents ${5 + 3 * i} 0 R >>`));
    objekt(5 + 3 * i, () => dazu(`<< /Length ${inhalt.length} >>\nstream\n${inhalt}\nendstream`));
    objekt(6 + 3 * i, () => { dazu(`<< /Type /XObject /Subtype /Image /Width ${b.w} /Height ${b.h} /ColorSpace ${farbe} /BitsPerComponent 8 /Filter /DCTDecode /Length ${b.bytes.length} >>\nstream\n`); dazu(b.bytes); dazu('\nendstream'); });
  });
  const anzahl = 4 + 3 * bilder.length, xref = pos;
  dazu(`xref\n0 ${anzahl}\n0000000000 65535 f \n` + lage.slice(1).map(o => String(o).padStart(10, '0') + ' 00000 n \n').join(''));
  dazu(`trailer\n<< /Size ${anzahl} /Root 1 0 R /Info 3 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  return new Blob(teile, { type: 'application/pdf' });
}

/* --- Dialog --- */
function dokScannen(it, kt) {
  const seiten = [];   // { quelle: Blob, ecken, bild: Blob, klein: Canvas, vorschau: { [modus]: Canvas } }
  const stand = { art: 'plan', modus: 'farbe', name: `${dokArt('plan', kt)} ${it.name}`.trim(), autoKamera: true };
  const schliessen = () => { dlg.oncancel = null; dlg.close(); seiten.forEach(s => scanFrei(s.klein, ...Object.values(s.vorschau || {}))); };
  const verwerfenOk = () => !seiten.length || confirm('Gescannte Seiten verwerfen?');
  dlg.oncancel = e => { e.preventDefault(); if (verwerfenOk()) schliessen(); };
  dlg.addEventListener('close', () => { dlg.oncancel = null; dlg.classList.remove('breit'); }, { once: true });   // auch beim automatischen Sperren
  dlg.classList.add('breit');

  const vorschau = s => {
    s.vorschau ||= {};
    return s.vorschau[stand.modus] ||= scanFiltern(s.klein, stand.modus);
  };
  // Neue oder geänderte Ecken übernehmen: begradigen und platzsparend merken
  const seiteFertig = async (s, quelle) => {
    const bild = scanEntzerren(quelle, s.ecken);
    s.bild = await scanBlob(bild, 0.92);
    if (!s.quelle) s.quelle = await scanBlob(quelle, 0.9);
    scanFrei(s.klein, ...Object.values(s.vorschau || {}));
    s.klein = scanVerkleinern(bild, SCAN_KLEIN); s.vorschau = {};
    scanFrei(bild);
  };
  const fotosLesen = async (dateien, status) => {
    if (dateien.length === 1) {
      status.textContent = 'Foto wird geladen …'; await scanPause();
      const quelle = await scanLaden(dateien[0]);
      return eckenAnsicht({ ecken: scanEckenFinden(quelle) || scanGanz(quelle) }, quelle, true);
    }
    for (const [i, f] of dateien.entries()) {   // mehrere Bilder: Ränder automatisch, Anpassen danach per Tipp auf die Seite
      status.textContent = `Bild ${i + 1} von ${dateien.length} wird begradigt …`; await scanPause();
      const quelle = await scanLaden(f), s = { ecken: scanEckenFinden(quelle) || scanGanz(quelle) };
      await seiteFertig(s, quelle); scanFrei(quelle);
      seiten.push(s);
    }
    uebersicht();
  };

  function uebersicht() {
    const knopf = (s, i) => `<div class="scanseite">
        <button type="button" class="thumb scanthumb" data-ecken="${i}" title="Seite ${i + 1}: Ränder anpassen"></button>
        <span>Seite ${i + 1}</span>
        <div class="scanknoepfe">${i ? `<button type="button" class="small" data-hoch="${i}" title="Eine Seite nach vorne" aria-label="Seite ${i + 1} nach vorne">↑</button>` : ''}
          <button type="button" class="small danger" data-weg="${i}" title="Seite entfernen" aria-label="Seite ${i + 1} entfernen">✕</button></div></div>`;
    dlg.innerHTML = `<form method="dialog"><h2>Plan scannen</h2>
      <p class="sub">${seiten.length ? 'Tipp auf eine Seite, um die Ränder anzupassen.' :
        'Plan möglichst flach und hell fotografieren, mit etwas Rand drumherum. Die App schneidet das Blatt aus und begradigt es.'}</p>
      <div class="scanseiten">${seiten.map(knopf).join('')}</div>
      <div class="scanknoepfe">
        <button type="button" class="primary" data-kamera>📷 ${seiten.length ? 'Weitere Seite fotografieren' : 'Seite fotografieren'}</button>
        <button type="button" data-galerie>Bild wählen …</button>
        <input type="file" accept="image/*" capture="environment" hidden data-kameradatei>
        <input type="file" accept="image/*" multiple hidden data-galeriedatei></div>
      <div class="scanstatus" role="status" aria-live="polite"></div>
      <div class="two">
        <label>Art<select name="art">${DOKARTEN.map(a => `<option value="${a.id}" ${a.id === stand.art ? 'selected' : ''}>${dokArt(a.id, kt)}</option>`).join('')}</select></label>
        <label>Darstellung<select name="modus">${SCAN_MODI.map(m => `<option value="${m.id}" ${m.id === stand.modus ? 'selected' : ''}>${m.name}</option>`).join('')}</select></label></div>
      ${feld('Bezeichnung', 'name', stand.name, 'required maxlength="100"')}
      <div class="fehlertext" data-fehler></div>
      <div class="dlg-actions"><button type="button" data-close>Abbrechen</button><button class="primary" type="submit" ${seiten.length ? '' : 'disabled'}>Als PDF speichern</button></div></form>`;
    const form = dlg.querySelector('form'), status = dlg.querySelector('.scanstatus'), fehler = dlg.querySelector('[data-fehler]');
    const kamera = dlg.querySelector('[data-kameradatei]'), galerie = dlg.querySelector('[data-galeriedatei]');
    const thumbs = () => dlg.querySelectorAll('[data-ecken]').forEach(b => {
      const v = vorschau(seiten[+b.dataset.ecken]), c = scanCanvas(v.width, v.height);
      c.getContext('2d').drawImage(v, 0, 0); b.replaceChildren(c);
    });
    thumbs();
    const lesen = async input => {
      const dateien = [...input.files]; input.value = '';
      if (!dateien.length) return;
      form.querySelectorAll('button').forEach(b => b.disabled = true);
      try { await fotosLesen(dateien, status); }
      catch (e) { uebersicht(); dlg.querySelector('[data-fehler]').textContent = e.nachricht || 'Das Foto konnte nicht gelesen werden.'; }
    };
    kamera.onchange = () => lesen(kamera); galerie.onchange = () => lesen(galerie);
    dlg.querySelector('[data-kamera]').onclick = () => kamera.click();
    dlg.querySelector('[data-galerie]').onclick = () => galerie.click();
    dlg.querySelector('[data-close]').onclick = () => { if (verwerfenOk()) schliessen(); };
    form.art.onchange = () => {
      const alt = `${dokArt(stand.art, kt)} ${it.name}`.trim();
      stand.art = form.art.value;
      if (form.name.value.trim() === alt) form.name.value = stand.name = `${dokArt(stand.art, kt)} ${it.name}`.trim();
    };
    form.modus.onchange = () => { stand.modus = form.modus.value; thumbs(); };
    form.name.oninput = () => { stand.name = form.name.value; };
    form.onclick = async e => {
      const b = e.target.closest('button'); if (!b) return;
      if (b.dataset.weg) { const [s] = seiten.splice(+b.dataset.weg, 1); scanFrei(s.klein, ...Object.values(s.vorschau)); return uebersicht(); }
      if (b.dataset.hoch) { const i = +b.dataset.hoch; [seiten[i - 1], seiten[i]] = [seiten[i], seiten[i - 1]]; return uebersicht(); }
      if (b.dataset.ecken) {
        const s = seiten[+b.dataset.ecken];
        status.textContent = 'Foto wird geladen …'; await scanPause();
        return eckenAnsicht(s, await scanLaden(s.quelle), false);
      }
    };
    form.onsubmit = async e => {
      e.preventDefault();
      const name = form.name.value.trim();
      if (!name) { fehler.textContent = 'Bitte eine Bezeichnung eingeben.'; return; }
      const knoepfe = form.querySelectorAll('button, select, input'); knoepfe.forEach(b => b.disabled = true);
      try {
        const bilder = [];
        for (const [i, s] of seiten.entries()) {
          status.textContent = `PDF wird erstellt – Seite ${i + 1} von ${seiten.length} …`; await scanPause();
          const voll = await scanLaden(s.bild, Infinity), fertig = scanFiltern(voll, stand.modus);
          const bytes = new Uint8Array(await (await scanBlob(fertig, stand.modus === 'sw' ? 0.72 : 0.8)).arrayBuffer());
          scanFrei(voll, fertig);
          const info = jpegInfo(bytes);
          if (!info) throw meldung('Das Bild konnte nicht umgewandelt werden.');
          bilder.push({ ...info, bytes });
        }
        const pdf = pdfAusBildern(bilder, name), id = uid();
        if (!entsperrt()) return;
        await dateiPut(id, pdf);
        (it.dokumente ||= []).push({ id, art: stand.art, name, datei: dateiname(name) + '.pdf', typ: 'application/pdf', datum: heute(), seiten: bilder.length });
        speichern(); schliessen(); render();
      } catch (err) {
        knoepfe.forEach(b => b.disabled = false); status.textContent = '';
        fehler.textContent = err.nachricht || 'Das PDF konnte nicht erstellt werden. Möglicherweise ist der Speicher des Geräts voll.';
      }
    };
    if (!seiten.length && stand.autoKamera) { stand.autoKamera = false; kamera.click(); }   // gleich die Kamera öffnen
  }

  // Ränder anpassen: vier Punkte auf die Blattecken ziehen
  function eckenAnsicht(s, quelle, neu) {
    let ecken = s.ecken.map(p => [...p]);
    dlg.innerHTML = `<form method="dialog"><h2>Ränder anpassen</h2>
      <p class="sub">Zieh die vier Punkte auf die Ecken des Plans.</p>
      <canvas class="scanecken" aria-label="Foto mit den vier Eckpunkten des Plans"></canvas>
      <div class="scanknoepfe" style="margin-top:10px">
        <button type="button" class="small" data-drehen>↻ Drehen</button>
        <button type="button" class="small" data-auto>Ränder suchen</button>
        <button type="button" class="small" data-ganz>Ganzes Foto</button></div>
      <div class="scanstatus" role="status" aria-live="polite"></div>
      <div class="fehlertext" data-fehler></div>
      <div class="dlg-actions"><button type="button" data-zurueck>${neu ? 'Foto verwerfen' : 'Zurück'}</button><button class="primary" type="submit">Übernehmen</button></div></form>`;
    const form = dlg.querySelector('form'), cv = dlg.querySelector('canvas'), x = cv.getContext('2d'), status = dlg.querySelector('.scanstatus');
    let a = 1, zug = -1, lupe = null;
    const groesse = () => {
      a = Math.min(1, 1400 / Math.max(quelle.width, quelle.height));
      cv.width = Math.round(quelle.width * a); cv.height = Math.round(quelle.height * a);
      const maxB = form.clientWidth || 600, maxH = Math.max(220, innerHeight * 0.58);
      const f = Math.min(maxB / cv.width, maxH / cv.height);
      cv.style.width = Math.round(cv.width * f) + 'px'; cv.style.height = Math.round(cv.height * f) + 'px';
    };
    const zeichnen = () => {
      const r = cv.width / cv.getBoundingClientRect().width || 1;   // Canvas-Pixel je Bildschirmpixel
      x.drawImage(quelle, 0, 0, cv.width, cv.height);
      const p = ecken.map(([u, v]) => [u * a, v * a]);
      x.fillStyle = 'rgba(0,0,0,.45)'; x.beginPath(); x.rect(0, 0, cv.width, cv.height);
      x.moveTo(...p[0]); p.slice(1).forEach(q => x.lineTo(...q)); x.closePath(); x.fill('evenodd');
      x.strokeStyle = '#2f8cff'; x.lineWidth = 3 * r; x.beginPath(); x.moveTo(...p[0]); p.slice(1).forEach(q => x.lineTo(...q)); x.closePath(); x.stroke();
      p.forEach(([u, v], i) => { x.beginPath(); x.arc(u, v, (i === zug ? 13 : 10) * r, 0, 2 * Math.PI); x.fillStyle = 'rgba(47,140,255,.35)'; x.fill(); x.lineWidth = 3 * r; x.strokeStyle = '#fff'; x.stroke(); });
      if (zug >= 0 && lupe) {   // Lupe, damit der Finger die Ecke nicht verdeckt
        const R = 55 * r, Z = 2.5, [u, v] = p[zug], lx = u < cv.width / 2 ? cv.width - R - 8 * r : R + 8 * r, ly = R + 8 * r;
        x.save(); x.beginPath(); x.arc(lx, ly, R, 0, 2 * Math.PI); x.clip();
        x.drawImage(quelle, (u - R / Z) / a, (v - R / Z) / a, (2 * R / Z) / a, (2 * R / Z) / a, lx - R, ly - R, 2 * R, 2 * R);
        x.strokeStyle = '#2f8cff'; x.lineWidth = 2 * r; x.beginPath(); x.moveTo(lx - 12 * r, ly); x.lineTo(lx + 12 * r, ly); x.moveTo(lx, ly - 12 * r); x.lineTo(lx, ly + 12 * r); x.stroke();
        x.restore(); x.beginPath(); x.arc(lx, ly, R, 0, 2 * Math.PI); x.lineWidth = 3 * r; x.strokeStyle = '#fff'; x.stroke();
      }
    };
    const punkt = e => { const b = cv.getBoundingClientRect(); return [(e.clientX - b.left) * cv.width / b.width / a, (e.clientY - b.top) * cv.height / b.height / a]; };
    cv.onpointerdown = e => {
      const [u, v] = punkt(e), b = cv.getBoundingClientRect(), proPx = cv.width / b.width / a;
      let best = -1, abst = 48 * proPx;
      ecken.forEach(([eu, ev], i) => { const d = Math.hypot(eu - u, ev - v); if (d < abst) { abst = d; best = i; } });
      if (best < 0) return;
      e.preventDefault(); cv.setPointerCapture?.(e.pointerId); zug = best; lupe = true; zeichnen();
    };
    cv.onpointermove = e => {
      if (zug < 0) return;
      const [u, v] = punkt(e);
      ecken[zug] = [Math.min(quelle.width, Math.max(0, u)), Math.min(quelle.height, Math.max(0, v))];
      zeichnen();
    };
    cv.onpointerup = cv.onpointercancel = () => { zug = -1; lupe = null; zeichnen(); };
    dlg.querySelector('[data-drehen]').onclick = () => {
      const alt = quelle; quelle = scanDrehen(alt); scanFrei(alt);
      s.quelle = null;   // gedrehtes Foto wird beim Übernehmen neu gemerkt
      ecken = scanEckenFinden(quelle) || scanGanz(quelle); groesse(); zeichnen();
    };
    dlg.querySelector('[data-auto]').onclick = () => {
      const g = scanEckenFinden(quelle);
      status.textContent = g ? '' : 'Keine Blattränder erkannt – bitte die Punkte von Hand setzen.';
      ecken = g || scanGanz(quelle); zeichnen();
    };
    dlg.querySelector('[data-ganz]').onclick = () => { ecken = [[0, 0], [quelle.width, 0], [quelle.width, quelle.height], [0, quelle.height]]; zeichnen(); };
    dlg.querySelector('[data-zurueck]').onclick = () => { scanFrei(quelle); uebersicht(); };
    form.onsubmit = async e => {
      e.preventDefault();
      form.querySelectorAll('button').forEach(b => b.disabled = true);
      status.textContent = 'Wird begradigt …'; await scanPause();
      try {
        s.ecken = ecken;
        await seiteFertig(s, quelle);
        scanFrei(quelle);
        if (neu) seiten.push(s);
        uebersicht();
      } catch (err) {
        form.querySelectorAll('button').forEach(b => b.disabled = false); status.textContent = '';
        dlg.querySelector('[data-fehler]').textContent = err.nachricht || 'Das Foto konnte nicht begradigt werden.';
      }
    };
    if (!dlg.open) dlg.showModal();
    groesse(); zeichnen();
  }

  dlg.innerHTML = '';
  dlg.showModal();
  uebersicht();
}

async function fotoDialog(mangel, fid) {
  const blob = await dateiHolen(fid);
  const url = blob ? URL.createObjectURL(blob) : '';
  if (url) bildUrls.push(url);
  dlg.innerHTML = `${url ? `<img class="gross" src="${url}" alt="Foto zum Mangel">` : '<p>Foto auf diesem Gerät nicht gefunden.</p>'}
    <div class="dlg-actions"><button class="danger" data-del>Foto löschen</button><button class="primary" data-close>Schließen</button></div>`;
  dlg.querySelector('[data-close]').onclick = () => dlg.close();
  dlg.querySelector('[data-del]').onclick = async () => {
    if (!confirm('Dieses Foto löschen?')) return;
    const weg = mangel.fotos.filter(f => f.id === fid);
    mangel.fotos = mangel.fotos.filter(f => f.id !== fid);
    speichern(); await dateienEntfernen(weg); dlg.close(); render();
  };
  dlg.classList.add('breit');
  dlg.showModal();
}
let fotoZiel = null;
document.getElementById('fotoFile').addEventListener('change', async e => {
  const files = [...e.target.files]; e.target.value = '';
  if (!files.length || !fotoZiel || !entsperrt()) return;
  try {
    (fotoZiel.fotos ||= []).push(...await fotosSpeichern(files));
    speichern(); render();
  } catch (err) { alert('Foto konnte nicht gespeichert werden. Möglicherweise ist der Speicher des Browsers voll.'); }
});

/* ---------- Prüfprotokolle ----------
 * Die Messwerte werden in der App erfasst (verschlüsselt wie alle Daten). Die Word-Datei entsteht erst auf Knopfdruck
 * aus einer hinterlegten Vorlage (.docx mit Platzhaltern {{FIRMA1}}, {{DATUM}}, {{Z1}} …), die ebenfalls verschlüsselt
 * in der App und in Google Drive liegt – Briefkopf und Formular landen so nie im öffentlichen App-Code.
 */
const DOCX_TYP = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const PROTOKOLL_ARTEN = [
  { id: 'rcd', name: 'RCD-Prüfung', kurz: 'RCD', zeilenJeSeite: 16, spalten: [
    { k: 'verteilung', l: 'Verteilung', breit: true, mitnehmen: true },
    { k: 'typ', l: 'RCD-Typ', ph: 'z. B. A 40/0,03' },
    { k: 'sicht', l: 'Sichtprüfung', io: true },
    { k: 'taste', l: 'Prüftaste', io: true },
    { k: 'zeit', l: 'Auslösezeit (ms)', zahl: true },
    { k: 'strom', l: 'Auslösestrom (mA)', zahl: true },
    { k: 'ui', l: 'UI < 50 V', ph: 'z. B. i.O.' },
  ] },
  { id: 'steckdose', name: 'Steckdosen-Prüfung', kurz: 'Steckdosen', zeilenJeSeite: 15, spalten: [
    { k: 'ort', l: 'Ort / Stromkreis', breit: true, mitnehmen: true },
    // Steckdosentyp: ein Feld in der App, im Formular ein Kreuz in der Spalte Schuko; in der Spalte CEE „16A“/„32A“
    // (ältere Einträge „CEE“ ohne Stromstärke bleiben lesbar und ergeben weiterhin ein Kreuz)
    { k: 'dose', l: 'Steckdosentyp', auswahl: [['schuko', 'Schuko'], ['cee16', 'CEE 16A'], ['cee32', 'CEE 32A'], ['beide', 'Schuko + CEE']],
      alt: { cee: 'CEE (ohne Ampere-Angabe)' },
      zellen: z => { const d = doseVon(z); return [d === 'schuko' || d === 'beide' ? 'X' : '',
        d === 'cee16' ? '16A' : d === 'cee32' ? '32A' : d === 'cee' || d === 'beide' ? 'X' : '']; } },
    { k: 'schutz', l: 'Überstromschutzorgan', ph: 'z. B. B16' },
    { k: 'zlpe', l: 'ZI L/PE (Ω)', zahl: true },
    { k: 'ilpe', l: 'I L/PE (A)', zahl: true },
    { k: 'zln', l: 'ZI L/N (Ω)', zahl: true },
    { k: 'iln', l: 'I L/N (A)', zahl: true },
  ] },
  // Einseitiges Formular: Kopfangaben + feste Prüfpunkte mit Ergebnis und Bemerkung
  { id: 'maschine', name: 'Maschinen-Prüfung', kurz: 'Maschine', formular: true, kats: ['maschinen', 'tore', 'kraene'],
    zeichenKopf: 17, zeichenBemerkung: 33,   // so viele Zeichen passen in 11 pt in eine Zelle
    felder: [
      { k: 'kunde', l: 'Kunde', ph: 'KUNDE' }, { k: 'anlage', l: 'Anlage', ph: 'ANLAGE' },
      { k: 'inventar', l: 'Inventar-Nr.', ph: 'INVENTAR' }, { k: 'hersteller', l: 'Hersteller', ph: 'HERSTELLER' },
      { k: 'standort', l: 'Standort', ph: 'STANDORT' }, { k: 'fabriknr', l: 'Fabriknummer', ph: 'FABRIKNR' },
      { k: 'datum', l: 'Prüfdatum', ph: 'DATUM', datum: true }, { k: 'baujahr', l: 'Baujahr', ph: 'BAUJAHR', zahl: true },
      { k: 'pruefer', l: 'Prüfung durchgeführt durch', ph: 'PRUEFER' }, { k: 'naechste', l: 'Nächste Prüfung', ph: 'NAECHSTE', datum: true },
    ],
    punkte: ['Dokumentation', 'Besichtigung der Anlage', 'Schutzabdeckungen', 'Zuleitung Schleifenimpedanz',
      'Isolationsmessung 500V DC', 'Durchgängigkeit Schutzleiter', 'RCD- testen, Prüfen', 'Sicherheitseinrichtungen',
      'Restspannungsprüfung', 'Hauptschalter', 'Not-Aus Funktion', 'Endbegrenzung', 'Funktionsprüfung',
      'Wiederkehrende Prüfung', 'DGUV-Kennzeichnung'] },
];
const PUNKT_ERGEBNIS = [['', '–'], ['io', 'In Ordnung'], ['mangel', 'Mangel'], ['behoben', 'Mangel behoben']];
const protArt = id => PROTOKOLL_ARTEN.find(a => a.id === id) || PROTOKOLL_ARTEN[0];
// Kurzbeschreibung für Listen: Anzahl Messungen bzw. bewertete Prüfpunkte
function protInfo(p) {
  const art = protArt(p.art);
  if (art.formular) {
    const n = (p.punkte || []).filter(x => x.s).length, m = (p.punkte || []).filter(x => x.s === 'mangel').length;
    return `${n} von ${art.punkte.length} Prüfpunkten bewertet${m ? ` · ${m} Mangel${m === 1 ? '' : '/Mängel'}` : ''}`;
  }
  const n = p.zeilen.filter(z => !zeileLeer(art, z)).length;
  return `${n} Messung${n === 1 ? '' : 'en'}`;
}
const plusMonate = (iso, monate) => {
  if (!iso) return '';
  const d = new Date(iso + 'T00:00:00'); d.setMonth(d.getMonth() + (Number(monate) || 12));
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};
// Zellen in der Reihenfolge der Word-Tabelle; i.O./n.i.O. belegt zwei Spalten mit einem Kreuz
const zellen = (art, z) => art.spalten.flatMap(s => s.io ? [z[s.k] === 'io' ? 'X' : '', z[s.k] === 'nio' ? 'X' : ''] : s.zellen ? s.zellen(z) : [z[s.k] || '']);
// Frühere Steckdosen-Protokolle hatten Zahlen in „Schuko“/„CEE“ – daraus den Typ ableiten
function doseVon(z) {
  if (z.dose || !(String(z.schuko || '').trim() || String(z.cee || '').trim())) return z.dose || '';
  const s = String(z.schuko || '').trim(), c = String(z.cee || '').trim();
  return s && c ? 'beide' : s ? 'schuko' : 'cee';
}
const zellenAnzahl = art => zellen(art, {}).length;
const zeileLeer = (art, z) => !art.spalten.some(s => String(z[s.k] || '').trim());
const vorlagenListe = () => (db.protokollVorlagen ||= { dokumente: [] }).dokumente;
const einstellungen = () => (db.einstellungen ||= {});

// Eingaben im Protokoll werden ohne Neuaufbau der Seite übernommen und kurz danach gespeichert
let eingabeTimer = null;
function eingabenSichern() {
  if (!eingabeTimer) return;
  clearTimeout(eingabeTimer); eingabeTimer = null;
  if (entsperrt()) speichern();
}
app.addEventListener('input', e => {
  if (e.target.id === 'suchfeld') { suche.text = e.target.value; return trefferZeigen(); }
  const el = e.target, it = aktuellesItem(), prot = aktuellesProtokoll();
  if (!prot || !entsperrt()) return;
  if (el.dataset.pk) {
    // Beim Formular folgt die nächste Prüfung dem Prüfdatum, solange sie nicht von Hand geändert wurde
    if (el.dataset.pk === 'datum' && protArt(prot.art).formular && it && prot.naechste === plusMonate(prot.datum, it.intervall)) {
      prot.naechste = plusMonate(el.value, it.intervall);
      const n = app.querySelector('[data-pk="naechste"]'); if (n) n.value = prot.naechste;
    }
    prot[el.dataset.pk] = el.value;
  }
  else if (el.dataset.z) { const z = prot.zeilen.find(x => x.id === el.dataset.z); if (z) z[el.dataset.k] = el.value; }
  else if (el.dataset.pt) { const pt = prot.punkte?.[Number(el.dataset.pt)]; if (pt) pt[el.dataset.k] = el.value; }
  else return;
  clearTimeout(eingabeTimer); eingabeTimer = setTimeout(eingabenSichern, 800);
});
// Enter im Suchfeld schließt auf dem Handy die Tastatur
app.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.id === 'suchfeld') e.target.blur(); });
app.addEventListener('change', e => {
  const d = e.target.dataset;
  if (e.target.matches('[data-pruefer]')) {
    const prot = aktuellesProtokoll(), n = nutzerListe().find(x => x.id === e.target.value);
    if (prot && n && entsperrt()) { prot.prueferId = n.id; prot.pruefer = n.name; clearTimeout(eingabeTimer); eingabeTimer = null; speichern(); }
    return;
  }
  if (!(d.pk || d.z || d.pt)) return;
  if (d.pt && d.k === 's') e.target.closest('.messzeile')?.classList.toggle('mangel', e.target.value === 'mangel');
  eingabenSichern();
});
function aktuellesItem() {
  const p = location.hash.replace(/^#\/?/, '').split('/');
  if (p[6] !== 'p' || !db) return null;
  return db.kunden.find(k => k.id === p[1])?.gebaeude.find(g => g.id === p[3])?.items.find(i => i.id === p[5]) || null;
}
function aktuellesProtokoll() {
  const p = location.hash.replace(/^#\/?/, '').split('/');
  return aktuellesItem()?.protokolle?.find(x => x.id === p[7]) || null;
}

function protokollAnlegen(k, g, kt, it, artId) {
  const e = einstellungen(), art = protArt(artId), ich = aktuellerNutzer();
  const pruefer = ich?.name || e.pruefer || '', prueferId = ich?.id || '';
  let p;
  if (art.formular) {
    p = { id: uid(), art: art.id, datum: heute(), kunde: k.name, anlage: it.name,
      inventar: '', hersteller: '', standort: [g.name, it.standort].filter(Boolean).join(' · '), fabriknr: '', baujahr: '',
      pruefer, prueferId, naechste: plusMonate(heute(), it.intervall),
      punkte: art.punkte.map(() => ({ s: '', t: '' })), erstellt: Date.now() };
    // Angaben zur Maschine aus dem letzten Protokoll übernehmen – die ändern sich ja nicht
    const vorher = [...(it.protokolle || [])].filter(x => x.art === art.id).sort((a, b) => (b.datum || '').localeCompare(a.datum || ''))[0];
    if (vorher) for (const f of ['inventar', 'hersteller', 'fabriknr', 'baujahr']) p[f] = vorher[f] || '';
  } else {
    const erste = { id: uid() };
    if (art.spalten[0].mitnehmen) erste[art.spalten[0].k] = it.name;
    p = { id: uid(), art: art.id, datum: heute(), firma1: k.name, firma2: k.ort || '',
      firma3: `${g.name} ${it.name}`.trim(), pruefer, prueferId, messgeraet: ich?.messgeraet || e.messgeraet || '',
      seriennummer: ich?.messgeraet ? ich.seriennummer || '' : e.seriennummer || '', zeilen: [erste], erstellt: Date.now() };
  }
  (it.protokolle ||= []).push(p);
  speichern();
  location.hash = `#/k/${k.id}/g/${g.id}/${kt.id}/${it.id}/p/${p.id}`;
}

// Prüfer eines Protokolls: einer der Nutzer (ältere Protokolle behalten ihren eingetippten Namen, bis jemand gewählt wird)
function prueferAuswahl(p, label) {
  const bekannt = nutzerListe().some(n => n.id === p.prueferId);
  return `<label>${esc(label)}<select data-pruefer>
    ${bekannt ? '' : `<option value="" selected>${esc(p.pruefer || '– bitte wählen –')}</option>`}${nutzerOptionen(p.prueferId)}
  </select></label>`;
}
function viewFormular(k, g, it, p, art) {
  const feldHtml = f => f.k === 'pruefer' ? prueferAuswahl(p, f.l) : `<label>${esc(f.l)}<input data-pk="${f.k}" value="${esc(p[f.k])}"
    ${f.datum ? 'type="date"' : `maxlength="45" autocomplete="off" ${f.zahl ? 'inputmode="numeric"' : ''}`}></label>`;
  app.innerHTML = `
    <div class="head"><h1>📝 ${esc(art.name)}</h1>
      <div class="actions">
        <button class="primary" data-act="prot-word">Word-Datei erstellen</button>
        <button data-act="prot-fertig">Fertig</button>
      </div>
      <p>${esc(k.name)} · ${esc(g.name)} · ${esc(it.name)} · Eingaben werden automatisch gespeichert</p></div>
    <div class="card protkopf">${art.felder.map(feldHtml).join('')}</div>
    <div class="head abstand"><h2 class="sec">Prüfpunkte</h2>
      <button data-act="punkte-io">Offene Punkte „In Ordnung“</button>
      <p>${esc(protInfo(p))}</p></div>
    <div class="list">${art.punkte.map((name, i) => {
      const pt = p.punkte[i] || (p.punkte[i] = { s: '', t: '' });
      return `<div class="card messzeile${pt.s === 'mangel' ? ' mangel' : ''}">
        <div class="zkopf"><b>${i + 1}. ${esc(name)}</b></div>
        <div class="mgrid">
          <label>Ergebnis<select data-pt="${i}" data-k="s">
            ${PUNKT_ERGEBNIS.map(([v, t]) => `<option value="${v}" ${(pt.s || '') === v ? 'selected' : ''}>${t}</option>`).join('')}
          </select></label>
          <label class="breit">Bemerkung<input data-pt="${i}" data-k="t" value="${esc(pt.t)}" maxlength="60" autocomplete="off"></label>
        </div>
      </div>`; }).join('')}
    </div>`;
}

function viewProtokoll(k, g, kt, it, p) {
  const art = protArt(p.art);
  if (art.formular) return viewFormular(k, g, it, p, art);
  const n = p.zeilen.filter(z => !zeileLeer(art, z)).length;
  const seiten = Math.max(1, Math.ceil(n / art.zeilenJeSeite));
  const kopf = (l, key, extra = '') => `<label>${l}<input data-pk="${key}" value="${esc(p[key])}" ${extra}></label>`;
  // Alte Steckdosen-Zeilen einmalig auf den Steckdosentyp umstellen
  for (const z of p.zeilen) if (art.id === 'steckdose' && !z.dose && (z.schuko || z.cee)) { z.dose = doseVon(z); delete z.schuko; delete z.cee; }
  // Ein gespeicherter Wert, den es in der Auswahl nicht mehr gibt (z. B. altes „CEE“), bleibt sichtbar
  const wahl = (s, z = {}) => s.io ? [['', '–'], ['io', 'i.O.'], ['nio', 'n.i.O.']]
    : s.auswahl ? [['', '–'], ...s.auswahl, ...(z[s.k] && !s.auswahl.some(a => a[0] === z[s.k]) ? [[z[s.k], s.alt?.[z[s.k]] || z[s.k]]] : [])] : null;
  const eingabe = (z, s) => wahl(s)
    ? `<label>${esc(s.l)}<select data-z="${esc(z.id)}" data-k="${s.k}">
        ${wahl(s, z).map(([v, t]) => `<option value="${esc(v)}" ${z[s.k] === v || (!z[s.k] && !v) ? 'selected' : ''}>${esc(t)}</option>`).join('')}
      </select></label>`
    : `<label class="${s.breit ? 'breit' : ''}">${esc(s.l)}<input data-z="${esc(z.id)}" data-k="${s.k}" value="${esc(z[s.k])}"
        ${s.zahl ? 'inputmode="decimal"' : ''} ${s.ph ? `placeholder="${esc(s.ph)}"` : ''} maxlength="60" autocomplete="off"></label>`;
  app.innerHTML = `
    <div class="head"><h1>📝 ${esc(art.name)}</h1>
      <div class="actions">
        <button class="primary" data-act="prot-word">Word-Datei erstellen</button>
        <button data-act="prot-fertig">Fertig</button>
      </div>
      <p>${esc(k.name)} · ${esc(g.name)} · ${esc(it.name)} · Eingaben werden automatisch gespeichert</p></div>
    <div class="card protkopf">
      ${kopf('Firma (Zeile 1)', 'firma1', 'maxlength="45"')}
      ${kopf('Firma (Zeile 2)', 'firma2', 'maxlength="45"')}
      ${kopf('Anlage (Zeile 3)', 'firma3', 'maxlength="45"')}
      ${kopf('Datum', 'datum', 'type="date"')}
      ${prueferAuswahl(p, 'Prüfer')}
      ${kopf('Messgerät', 'messgeraet', 'maxlength="40"')}
      ${kopf('Seriennummer', 'seriennummer', 'maxlength="40"')}
    </div>
    <div class="head abstand"><h2 class="sec">Messwerte</h2>
      <p>${n} Messung${n === 1 ? '' : 'en'} · ergibt ${seiten} Seite${seiten === 1 ? '' : 'n'} (${art.zeilenJeSeite} Zeilen je Seite)</p></div>
    <div class="list">${p.zeilen.map((z, i) => `
      <div class="card messzeile">
        <div class="zkopf"><b>Zeile ${i + 1}</b>
          <button class="small danger" data-act="zeile-del" data-id="${esc(z.id)}">Entfernen</button></div>
        <div class="mgrid">${art.spalten.map(s => eingabe(z, s)).join('')}</div>
      </div>`).join('')}
    </div>
    <div class="foot"><button class="primary" data-act="zeile-neu">+ Zeile</button>
      <span>Neue Zeilen übernehmen „${esc(art.spalten[0].l)}“ aus der Zeile davor.</span></div>`;
}

/* --- .docx lesen und schreiben (eine .docx ist ein ZIP-Archiv) – ohne fremde Bibliotheken --- */
const CRC_TAB = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let i = 0; i < 8; i++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(b) { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = CRC_TAB[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
const durchStrom = async (bytes, s) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(s)).arrayBuffer());
function zipLesen(buf) {
  const b = new Uint8Array(buf), v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let e = b.length - 22;
  while (e >= 0 && v.getUint32(e, true) !== 0x06054b50) e--;
  if (e < 0) throw meldung('Die Datei ist keine Word-Datei (.docx).');
  const anzahl = v.getUint16(e + 10, true), out = [];
  let p = v.getUint32(e + 16, true);
  for (let i = 0; i < anzahl; i++) {
    if (v.getUint32(p, true) !== 0x02014b50) throw meldung('Die Word-Datei ist beschädigt.');
    const nl = v.getUint16(p + 28, true), off = v.getUint32(p + 42, true);
    const start = off + 30 + v.getUint16(off + 26, true) + v.getUint16(off + 28, true), csize = v.getUint32(p + 20, true);
    out.push({ name: td.decode(b.subarray(p + 46, p + 46 + nl)), methode: v.getUint16(p + 10, true),
      crc: v.getUint32(p + 16, true), csize, usize: v.getUint32(p + 24, true), daten: b.slice(start, start + csize) });
    p += 46 + nl + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
  }
  return out;
}
async function zipEntpacken(z) {
  if (z.methode === 0) return z.daten;
  if (z.methode === 8) return durchStrom(z.daten, new DecompressionStream('deflate-raw'));
  throw meldung('Die Word-Datei ist in einem unbekannten Format gepackt.');
}
async function zipSetzen(z, bytes) {
  z.usize = bytes.length; z.crc = crc32(bytes);
  try { z.daten = await durchStrom(bytes, new CompressionStream('deflate-raw')); z.methode = 8; }
  catch (e) { z.daten = bytes; z.methode = 0; }   // ältere Browser: ungepackt speichern
  z.csize = z.daten.length;
}
function zipBauen(eintraege, typ) {
  const teile = [], zentral = [];
  let off = 0;
  const kopf = (laenge, sig) => {
    const d = new DataView(new ArrayBuffer(laenge));
    d.setUint32(0, sig, true);
    return d;
  };
  for (const z of eintraege) {
    const n = te.encode(z.name);
    const l = kopf(30, 0x04034b50);
    l.setUint16(4, 20, true); l.setUint16(6, 0x0800, true); l.setUint16(8, z.methode, true); l.setUint16(12, 0x21, true);
    l.setUint32(14, z.crc, true); l.setUint32(18, z.csize, true); l.setUint32(22, z.usize, true); l.setUint16(26, n.length, true);
    teile.push(l, n, z.daten);
    const c = kopf(46, 0x02014b50);
    c.setUint16(4, 20, true); c.setUint16(6, 20, true); c.setUint16(8, 0x0800, true); c.setUint16(10, z.methode, true); c.setUint16(14, 0x21, true);
    c.setUint32(16, z.crc, true); c.setUint32(20, z.csize, true); c.setUint32(24, z.usize, true); c.setUint16(28, n.length, true); c.setUint32(42, off, true);
    zentral.push(c, n);
    off += 30 + n.length + z.daten.length;
  }
  const groesse = zentral.reduce((s, x) => s + x.byteLength, 0);
  const e = kopf(22, 0x06054b50);
  e.setUint16(8, eintraege.length, true); e.setUint16(10, eintraege.length, true); e.setUint32(12, groesse, true); e.setUint32(16, off, true);
  return new Blob([...teile, ...zentral, e], { type: typ });
}

/* --- Vorlage füllen --- */
const xmlEsc = s => String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '')
  .replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
// Wie auf dem Papierformular: Eintrag auf einer Unterstrich-Linie
const linie = (v, links, gesamt) => { v = String(v || '').trim(); return v ? '_'.repeat(links) + v + '_'.repeat(Math.max(3, gesamt - links - v.length)) : '_'.repeat(gesamt); };
function vorlagePruefen(xml, art) {
  if (art.formular) {
    const n = new Set(xml.match(/\{\{P\d+I\}\}/g)).size;
    if (!xml.includes('{{KUNDE}}') || !n)
      throw meldung(`Diese Datei enthält keine App-Platzhalter. Bitte die Datei „App-Vorlage ${art.kurz}.docx“ wählen.`);
    if (n !== art.punkte.length)
      throw meldung(`Die Vorlage hat ${n} Prüfpunkte, für die ${art.name} werden ${art.punkte.length} erwartet. Ist es die richtige Vorlage?`);
    return;
  }
  if (!xml.includes('{{Z1}}') || !xml.includes('{{DATUM}}'))
    throw meldung(`Diese Datei enthält keine App-Platzhalter. Bitte die Datei „App-Vorlage ${art.kurz}.docx“ wählen.`);
  const n = new Set(xml.match(/\{\{Z\d+\}\}/g)).size;
  if (n !== zellenAnzahl(art))
    throw meldung(`Die Vorlage hat ${n} Tabellenspalten, für die ${art.name} werden ${zellenAnzahl(art)} erwartet. Ist es die richtige Vorlage?`);
}
// Folgeseiten beginnen mit einem Seitenumbruch vor dem ersten Absatz
function seitenumbruch(x) {
  const m = /<w:p(?: [^>]*)?>/.exec(x);
  if (!m) return x;
  if (m[0].endsWith('/>')) return x.slice(0, m.index) + '<w:p><w:pPr><w:pageBreakBefore/></w:pPr></w:p>' + x.slice(m.index + m[0].length);
  let i = m.index + m[0].length;
  if (!x.startsWith('<w:pPr>', i)) return x.slice(0, i) + '<w:pPr><w:pageBreakBefore/></w:pPr>' + x.slice(i);
  i += 7;
  const vorher = /^(<w:pStyle [^>]*\/>)?(<w:keepNext(?: [^>]*)?\/>)?(<w:keepLines(?: [^>]*)?\/>)?(<w:pageBreakBefore(?: [^>]*)?\/>)?/.exec(x.slice(i));
  return x.slice(0, i) + (vorher[1] || '') + (vorher[2] || '') + (vorher[3] || '') + '<w:pageBreakBefore/>' + x.slice(i + vorher[0].length);
}
// Einseitiges Formular: nur Platzhalter ersetzen. Lange Einträge in Tabellenzellen werden kleiner geschrieben
// (bis 7 pt), damit die Zeile nicht umbricht und das Formular auf eine Seite passt.
function formularXml(xml, art, p) {
  const w = formularWerte(art, p);
  xml = xml.replace(/<w:r><w:rPr>((?:(?!<\/w:rPr>).)*)<\/w:rPr><w:t xml:space="preserve">\{\{([A-Z0-9]+)\}\}<\/w:t><\/w:r>/g, (m, rpr, key) => {
    const platz = /^P\d+T$/.test(key) ? art.zeichenBemerkung : art.zeichenKopf, laenge = String(w[key] ?? '').length;
    if (!platz || laenge <= platz) return m;
    const sz = Math.max(14, Math.floor(22 * platz / laenge));
    rpr = rpr.replace(/<w:szCs? [^>]*\/>/g, '') + `<w:sz w:val="${sz}"/><w:szCs w:val="${sz}"/>`;
    return `<w:r><w:rPr>${rpr}</w:rPr><w:t xml:space="preserve">{{${key}}}</w:t></w:r>`;
  });
  return xml.replace(/\{\{([A-Z0-9]+)\}\}/g, (_, key) => xmlEsc(w[key] ?? ''));
}
function formularWerte(art, p) {
  const w = { UNTERSCHRIFT: '{{UNTERSCHRIFT}}' };   // wird danach durch das Bild ersetzt
  for (const f of art.felder) w[f.ph] = f.datum ? (p[f.k] ? datum(p[f.k]) : '') : p[f.k];
  art.punkte.forEach((_, i) => {
    const pt = p.punkte?.[i] || {}, n = i + 1;
    w[`P${n}I`] = pt.s === 'io' ? 'X' : '';
    w[`P${n}M`] = pt.s === 'mangel' || pt.s === 'behoben' ? 'X' : '';
    w[`P${n}B`] = pt.s === 'behoben' ? 'X' : '';
    w[`P${n}T`] = pt.t;
  });
  return w;
}
function dokumentXml(xml, art, p) {
  if (art.formular) return formularXml(xml, art, p);
  const a = xml.indexOf('<w:body>') + 8, e = xml.lastIndexOf('<w:sectPr');
  if (a < 8 || e < a) throw meldung('Die Vorlage hat einen unbekannten Aufbau.');
  const seite = xml.slice(a, e), t = seite.indexOf('{{Z1}}');
  const zs = Math.max(seite.lastIndexOf('<w:tr>', t), seite.lastIndexOf('<w:tr ', t)), ze = seite.indexOf('</w:tr>', t) + 7;
  if (t < 0 || zs < 0 || ze < 7) throw meldung('In der Vorlage fehlt die Tabellenzeile mit {{Z1}}.');
  const muster = seite.slice(zs, ze);
  const zeilen = p.zeilen.filter(z => !zeileLeer(art, z));
  const n = art.zeilenJeSeite, seiten = Math.max(1, Math.ceil(zeilen.length / n));
  const werte = {
    FIRMA1: linie(p.firma1, 8, 30), FIRMA2: linie(p.firma2, 8, 30), FIRMA3: linie(p.firma3, 7, 30),
    DATUM: linie(p.datum ? datum(p.datum) : '', 2, 15), PRUEFER: linie(p.pruefer, 1, 18),
    MESSGERAET: linie(p.messgeraet, 1, 22), SERIENNUMMER: linie(p.seriennummer, 1, 20),
    UNTERSCHRIFT: '{{UNTERSCHRIFT}}',   // wird danach durch das Bild ersetzt
  };
  let out = '';
  for (let s = 0; s < seiten; s++) {
    const teil = zeilen.slice(s * n, s * n + n);
    const reihen = Array.from({ length: n }, (_, i) => {
      const c = teil[i] ? zellen(art, teil[i]) : [];
      return muster.replace(/\{\{Z(\d+)\}\}/g, (_, j) => xmlEsc(c[j - 1]));
    }).join('');
    let x = seite.slice(0, zs) + reihen + seite.slice(ze);
    const w = { ...werte, SEITE: linie(`${s + 1}/${seiten}`, 5, 18) };
    x = x.replace(/\{\{([A-Z0-9]+)\}\}/g, (_, key) => xmlEsc(w[key] ?? ''));
    if (s > 0) {
      // Kennungen von Logo/Textfeldern je Seite eindeutig halten, sonst meldet Word einen Fehler
      x = seitenumbruch(x)
        .replace(/(<wp:docPr id=")(\d+)/g, (_, v, id) => v + (Number(id) + s * 1000))
        .replace(/(<(?:wps|pic|wpg):cNvPr id=")(\d+)/g, (_, v, id) => v + (Number(id) + s * 1000))
        .replace(/_x0000_s(\d+)/g, (_, id) => '_x0000_s' + (Number(id) + s * 1000))
        .replace(/ w14:(?:paraId|textId|anchorId)="[0-9A-Fa-f]+"/g, '')
        .replace(/<w:bookmark(?:Start|End) [^>]*\/>/g, '');
    }
    out += x;
  }
  return xml.slice(0, a) + out + xml.slice(e);
}
/* --- Unterschrift des Prüfers als Bild an der Stelle {{UNTERSCHRIFT}} --- */
// Mit der Unterschrift eines anderen Nutzers nur, wenn dieser seine PIN eingibt
async function unterschriftFuer(p) {
  const n = nutzerListe().find(x => x.id === p.prueferId);
  if (!n?.unterschrift) return null;
  if (n.id !== aktuellerNutzer()?.id) {
    const w = await pinDialog(n, `Das Protokoll wird mit der Unterschrift von ${n.name} erstellt. Dazu muss ${n.name} die PIN eingeben.`, { ohne: 'Ohne Unterschrift' });
    if (w === 'ohne') return null;
    if (w !== 'ok') throw Object.assign(meldung('Abgebrochen.'), { abbruch: true });
  }
  const blob = await dateiHolen(n.unterschrift.id);
  if (!blob) throw meldung(`Die Unterschrift von ${n.name} ist auf diesem Gerät nicht vorhanden. Melde dich bei Google Drive an, damit sie geladen wird.`);
  return blob;
}
const UNTERSCHRIFT_RUN = /<w:r>(?:<w:rPr>(?:(?!<\/w:rPr>).)*<\/w:rPr>)?<w:t(?: [^>]*)?>\{\{UNTERSCHRIFT\}\}<\/w:t><\/w:r>/g;
const UNTERSCHRIFT_REL = 'rIdAppUnterschrift', UNTERSCHRIFT_DATEI = 'word/media/app_unterschrift.png';
// Frei schwebendes Bild, links an der Textstelle, Unterkante knapp unter der Grundlinie – verschiebt keinen Text
const unterschriftDrawing = (nr, cx, cy) => `<w:r><w:drawing><wp:anchor distT="0" distB="0" distL="0" distR="0" simplePos="0" ` +
  `relativeHeight="${251700000 + nr}" behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/>` +
  `<wp:positionH relativeFrom="character"><wp:posOffset>36000</wp:posOffset></wp:positionH>` +
  `<wp:positionV relativeFrom="line"><wp:posOffset>${170000 - cy}</wp:posOffset></wp:positionV>` +
  `<wp:extent cx="${cx}" cy="${cy}"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:wrapNone/>` +
  `<wp:docPr id="${50000 + nr}" name="Unterschrift ${nr}"/><wp:cNvGraphicFramePr>` +
  `<a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>` +
  `<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">` +
  `<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr><pic:cNvPr id="${50000 + nr}" name="Unterschrift ${nr}"/><pic:cNvPicPr/></pic:nvPicPr>` +
  `<pic:blipFill><a:blip r:embed="${UNTERSCHRIFT_REL}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>` +
  `<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="${cx}" cy="${cy}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>` +
  `</pic:pic></a:graphicData></a:graphic></wp:anchor></w:drawing></w:r>`;
async function unterschriftEinsetzen(eintraege, xml, blob) {
  if (!blob) return xml.replace(UNTERSCHRIFT_RUN, '');
  const bmp = await createImageBitmap(blob);
  const EMU = 360000, f = Math.min(4.5 * EMU / bmp.width, 1 * EMU / bmp.height);   // höchstens 4,5 × 1 cm
  const cx = Math.round(bmp.width * f), cy = Math.round(bmp.height * f);
  bmp.close?.();
  let nr = 0;
  xml = xml.replace(UNTERSCHRIFT_RUN, () => unterschriftDrawing(++nr, cx, cy));
  if (!nr) return xml;
  const eintrag = async (name, bytes) => {
    let z = eintraege.find(x => x.name === name);
    if (!z) eintraege.push(z = { name });
    await zipSetzen(z, bytes);
  };
  const lesen = async name => { const z = eintraege.find(x => x.name === name); return z ? td.decode(await zipEntpacken(z)) : null; };
  await eintrag(UNTERSCHRIFT_DATEI, new Uint8Array(await blob.arrayBuffer()));
  const rels = await lesen('word/_rels/document.xml.rels');
  if (!rels) throw meldung('Die Vorlage hat einen unbekannten Aufbau.');
  if (!rels.includes(`Id="${UNTERSCHRIFT_REL}"`)) await eintrag('word/_rels/document.xml.rels', te.encode(rels.replace('</Relationships>',
    `<Relationship Id="${UNTERSCHRIFT_REL}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/app_unterschrift.png"/></Relationships>`)));
  const typen = await lesen('[Content_Types].xml');
  if (typen && !/<Default Extension="png"/i.test(typen))
    await eintrag('[Content_Types].xml', te.encode(typen.replace(/(<Types[^>]*>)/, '$1<Default Extension="png" ContentType="image/png"/>')));
  return xml;
}

async function protokollDocx(p) {
  const art = protArt(p.art);
  const v = vorlagenListe().find(x => x.art === art.id);
  if (!v) throw meldung(`Für die ${art.name} ist noch keine Word-Vorlage hinterlegt. Auf der Startseite unter „Prüfprotokolle: Vorlagen & Messgerät“ kannst du sie auswählen.`);
  const blob = await dateiHolen(v.id);
  if (!blob) throw meldung('Die Word-Vorlage ist auf diesem Gerät nicht vorhanden. Melde dich bei Google Drive an, damit sie geladen wird.');
  const eintraege = zipLesen(await blob.arrayBuffer());
  const doc = eintraege.find(z => z.name === 'word/document.xml');
  if (!doc) throw meldung('Die Vorlage ist keine gültige Word-Datei.');
  const xml = td.decode(await zipEntpacken(doc));
  vorlagePruefen(xml, art);
  const unterschrift = await unterschriftFuer(p);
  let x = dokumentXml(xml, art, p);
  const platz = x.includes('{{UNTERSCHRIFT}}');
  x = await unterschriftEinsetzen(eintraege, x, unterschrift);
  await zipSetzen(doc, te.encode(x));
  return { blob: zipBauen(eintraege, DOCX_TYP), ohnePlatz: !!unterschrift && !platz };
}
const dateiname = s => s.replace(/[\\/:*?"<>|]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
async function protokollWord(k, g, it, p, knopf) {
  const art = protArt(p.art);
  eingabenSichern();
  if (knopf) { knopf.disabled = true; knopf.textContent = 'Wird erstellt …'; }
  try {
    const { blob, ohnePlatz } = await protokollDocx(p);
    const name = dateiname(`Prüfprotokoll ${art.kurz} ${k.name} ${g.name} ${it.name} ${datum(p.datum)}`) + '.docx';
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    // Zusätzlich als Prüfbericht beim Gerät ablegen (ersetzt die Fassung desselben Protokolls)
    const alt = (it.dokumente ||= []).filter(d => d.protokoll === p.id);
    const id = uid();
    await dateiPut(id, blob);
    it.dokumente = it.dokumente.filter(d => d.protokoll !== p.id);
    it.dokumente.push({ id, art: 'bericht', name: `Prüfprotokoll ${art.kurz} vom ${datum(p.datum)}`, datei: name, typ: DOCX_TYP, datum: heute(), protokoll: p.id });
    if (ohnePlatz) alert(`Die Word-Vorlage für die ${art.name} hat noch keinen Platz für die Unterschrift – das Protokoll wurde ohne Unterschrift erstellt.\n\n` +
      'Bitte unter „Prüfprotokolle: Vorlagen & Messgerät“ die neue App-Vorlage hochladen.');
    if (p.datum && p.datum > (it.letztePruefung || '') &&
      confirm(`Die Word-Datei wurde erstellt und unter „Dokumente“ abgelegt.\n\nLetzte Prüfung von „${it.name}“ auf den ${datum(p.datum)} setzen?`)) it.letztePruefung = p.datum;
    speichern(); dateienEntfernen(alt);
  } catch (e) {
    if (!e.abbruch) alert(e.nachricht || 'Die Word-Datei konnte nicht erstellt werden.');
  } finally {
    if (knopf?.isConnected) { knopf.disabled = false; knopf.textContent = 'Word-Datei erstellen'; }
  }
}

function vorlagenForm() {
  const e = einstellungen();
  const stand = art => { const v = vorlagenListe().find(x => x.art === art.id); return v ? `hinterlegt: ${esc(v.datei)} (${datum(v.datum)})` : 'noch keine Vorlage'; };
  formular('Prüfprotokolle: Vorlagen & Messgerät',
    PROTOKOLL_ARTEN.map(art => `<label>Word-Vorlage ${esc(art.name)} – <span class="sub">${stand(art)}</span>
      <input type="file" name="vorlage_${art.id}"></label>`).join('') +
    `<p class="sub">Nur nötig beim ersten Mal oder wenn sich das Formular ändert. Die Vorlagen werden verschlüsselt gespeichert
      und über Google Drive auf deine anderen Geräte übertragen.</p>` +
    `<p class="sub">Prüfer, Messgerät und Unterschrift kommen aus dem Profil des Nutzers (oben auf 👤 tippen).
      Das Messgerät hier gilt nur für Nutzer, die in ihrem Profil keins eingetragen haben.</p>` +
    `<div class="two">${feld('Messgerät', 'messgeraet', e.messgeraet, 'maxlength="40"')}${feld('Seriennummer', 'seriennummer', e.seriennummer, 'maxlength="40"')}</div>`,
    async (d, form) => {
      for (const art of PROTOKOLL_ARTEN) {
        const f = form.querySelector(`[name=vorlage_${art.id}]`).files[0];
        if (!f) continue;
        let xml;
        try {
          const doc = zipLesen(await f.arrayBuffer()).find(z => z.name === 'word/document.xml');
          if (!doc) throw meldung('');
          xml = td.decode(await zipEntpacken(doc));
        } catch (err) { throw meldung(`„${f.name}“ ist keine gültige Word-Datei (.docx). Falls Google Drive die Datei in ein Google-Dokument umgewandelt hat, bitte die originale .docx-Datei verwenden.`); }
        vorlagePruefen(xml, art);
        const id = uid();
        await dateiPut(id, new Blob([f], { type: DOCX_TYP }));
        const liste = vorlagenListe(), alt = liste.filter(x => x.art === art.id);
        db.protokollVorlagen.dokumente = [...liste.filter(x => x.art !== art.id), { id, art: art.id, name: f.name, datei: f.name, typ: DOCX_TYP, datum: heute() }];
        dateienEntfernen(alt);
      }
      Object.assign(e, { messgeraet: d.messgeraet.trim(), seriennummer: d.seriennummer.trim() });
    });
}

// Derzeit ohne Button in der App (auf Wunsch entfernt) – bei Bedarf wieder über einen Knopf mit data-act="pw-aendern" anbinden
function passwortAendernForm() {
  formular('App-Passwort ändern',
    `<label>Bisheriges Passwort<input type="password" name="alt" autocomplete="current-password" required autofocus></label>
     <label>Neues Passwort (mind. ${MIN_PASSWORT} Zeichen)<input type="password" name="neu" autocomplete="new-password" minlength="${MIN_PASSWORT}" required></label>
     <label>Neues Passwort wiederholen<input type="password" name="neu2" autocomplete="new-password" required></label>
     <p class="sub">Auf deinen anderen Geräten gilt das neue Passwort, sobald sie das nächste Mal mit Google Drive abgeglichen haben.</p>`,
    async d => {
      if (d.neu.length < MIN_PASSWORT) throw meldung(`Das neue Passwort muss mindestens ${MIN_PASSWORT} Zeichen haben.`);
      if (d.neu !== d.neu2) throw meldung('Die beiden neuen Passwörter stimmen nicht überein.');
      let dekX;
      try { dekX = await schluesselOeffnen(schluessel, d.alt, true); }
      catch (e) { throw meldung('Das bisherige Passwort ist falsch.'); }
      const s = await schluesselVerpacken(dekX, d.neu, schluessel);
      localStorage.setItem(SKEY, JSON.stringify(s)); schluessel = s;
      syncPlanen();
      alert('Das App-Passwort wurde geändert.');
      return 'ohneSpeichern';   // an den Kundendaten hat sich nichts geändert
    }, 'Passwort ändern');
}
function passwortAbfragen(titel, text) {
  return new Promise((res, rej) => {
    dlg.innerHTML = `<form method="dialog"><h2>${esc(titel)}</h2><p class="sub">${esc(text)}</p>
      <label>Passwort<input type="password" name="pw" required autofocus></label>
      <div class="dlg-actions"><button type="button" data-close>Abbrechen</button><button class="primary" type="submit">Weiter</button></div></form>`;
    const form = dlg.querySelector('form');
    dlg.querySelector('[data-close]').onclick = () => { dlg.close(); rej(meldung('Abgebrochen.')); };
    form.onsubmit = e => { e.preventDefault(); const pw = form.pw.value; dlg.close(); res(pw); };
    dlg.classList.remove('breit');
    dlg.showModal();
  });
}

/* ---------- Aktionen ---------- */
app.addEventListener('click', e => {
  if (!entsperrt()) return;
  const b = e.target.closest('[data-act]'); if (!b) return;
  const p = location.hash.replace(/^#\/?/, '').split('/');
  const kunde = db.kunden.find(k => k.id === p[1]);
  const geb = kunde?.gebaeude.find(g => g.id === p[3]);
  const kt = KATS.find(k => k.id === p[4]);
  const item = geb?.items.find(i => i.id === p[5]);
  const id = b.dataset.id;
  const weg = (liste, text, istDatei = false) => {
    const i = liste.findIndex(x => x.id === id);
    if (i >= 0 && confirm(text(liste[i]))) {
      const dateien = dateiEintraege(liste[i]);   // zugehörige Fotos/Dokumente mit entfernen
      if (istDatei) dateien.push(liste[i]);
      liste.splice(i, 1); speichern(); render(); dateienEntfernen(dateien);
    }
  };
  switch (b.dataset.act) {
    case 'nutzer-waehlen': { const n = nutzerListe().find(x => x.id === id); return n && nutzerWaehlen(n); }
    case 'nutzer-neu': return nutzerForm();
    case 'nutzer-verwalten': return nutzerVerwalten();
    case 'ansicht': localStorage.setItem(AKEY, id === 'alle' ? 'alle' : 'meine'); return render();
    case 'filter': {
      suche.filter = id || '';
      app.querySelectorAll('[data-act="filter"]').forEach(x => {
        const an = (x.dataset.id || '') === suche.filter;
        x.classList.toggle('aktiv', an); x.setAttribute('aria-pressed', an);
      });
      return trefferZeigen();
    }
    case 'kunde-neu': return kundeForm();
    case 'kunde-edit': return kundeForm(db.kunden.find(k => k.id === id));
    case 'kunde-del': return weg(db.kunden, k => `Kunde „${k.name}“ mit allen Gebäudeteilen und Einträgen löschen?`);
    case 'geb-neu': return gebForm(kunde);
    case 'geb-edit': return gebForm(kunde, kunde.gebaeude.find(g => g.id === id));
    case 'geb-del': return weg(kunde.gebaeude, g => `Gebäudeteil „${g.name}“ mit allen Einträgen löschen?`);
    case 'item-neu': return itemForm(geb, kt);
    case 'qr-zeigen': return qrZeigen(item);
    case 'item-edit': return itemForm(geb, kt, geb.items.find(i => i.id === id));
    case 'item-del': return weg(geb.items, i => `„${i.name}“ löschen?`);
    case 'mangel-neu': return mangelForm(item);
    case 'mangel-del': return weg(item.maengel, m => `Mangel „${m.text}“ löschen?`);
    case 'foto-neu': fotoZiel = item.maengel.find(x => x.id === id); return document.getElementById('fotoFile').click();
    case 'foto-zeigen': return fotoDialog(item.maengel.find(x => x.id === b.dataset.mangel), id);
    case 'dok-neu': return dokForm(item, kt);
    case 'dok-scan': return dokScannen(item, kt);
    case 'dok-open': return dokOeffnen(id);
    case 'dok-del': return weg(item.dokumente, d => `Dokument „${d.name}“ löschen?`, true);
    case 'mangel-toggle': {
      const m = item.maengel.find(x => x.id === id);
      m.behoben = !m.behoben; m.behobenAm = m.behoben ? heute() : '';
      speichern(); return render();
    }
    case 'prot-neu':
      return auswahlDialog('Neues Prüfprotokoll', 'Welches Formular möchtest du ausfüllen?',
        [...PROTOKOLL_ARTEN.map(a => ({ wert: a.id, label: a.name,
          klasse: (a.kats ? a.kats.includes(kt.id) : !['maschinen', 'tore', 'kraene'].includes(kt.id)) && a.id !== 'steckdose' ? 'primary' : '' })),
         { wert: 'abbrechen', label: 'Abbrechen' }])
        .then(w => { if (w !== 'abbrechen' && entsperrt()) protokollAnlegen(kunde, geb, kt, item, w); });
    case 'prot-word': {
      const prot = id ? item.protokolle.find(x => x.id === id) : aktuellesProtokoll();
      return prot && protokollWord(kunde, geb, item, prot, b);
    }
    case 'prot-del': return weg(item.protokolle, x => `${protArt(x.art).name} vom ${datum(x.datum)} löschen?\n\nEine bereits erstellte Word-Datei bleibt unter „Dokumente“ erhalten.`);
    case 'prot-fertig': location.hash = `#/k/${kunde.id}/g/${geb.id}/${kt.id}/${item.id}`; return;
    case 'zeile-neu': {
      const prot = aktuellesProtokoll(), art = protArt(prot.art), s0 = art.spalten[0];
      const z = { id: uid() };
      if (s0.mitnehmen && prot.zeilen.length) z[s0.k] = prot.zeilen[prot.zeilen.length - 1][s0.k] || '';
      prot.zeilen.push(z); clearTimeout(eingabeTimer); eingabeTimer = null; speichern(); render();
      const feld2 = app.querySelector(`[data-z="${z.id}"][data-k="${art.spalten[1].k}"]`);
      feld2?.closest('.messzeile').scrollIntoView({ block: 'center' }); feld2?.focus();
      return;
    }
    case 'zeile-del': {
      const prot = aktuellesProtokoll(), z = prot.zeilen.find(x => x.id === id);
      if (!z || (!zeileLeer(protArt(prot.art), z) && !confirm('Diese Zeile mit ihren Messwerten entfernen?'))) return;
      prot.zeilen = prot.zeilen.filter(x => x !== z); clearTimeout(eingabeTimer); eingabeTimer = null; speichern(); return render();
    }
    case 'punkte-io': {
      const prot = aktuellesProtokoll();
      if (!prot?.punkte) return;
      prot.punkte.forEach(pt => { if (!pt.s) pt.s = 'io'; });
      eingabenSichern(); speichern(); return render();
    }
    case 'vorlagen': return vorlagenForm();
    case 'export': return exportieren();
    case 'import': return document.getElementById('importFile').click();
    case 'kunde-import': return document.getElementById('kundenImportFile').click();
  }
});

/* ---------- Datensicherung (verschlüsselt) ---------- */
const SICHERUNG_FORMAT = 'dguv-v3-sicherung-verschluesselt';
const alsDataUrl = blob => new Promise((res, rej) => {
  const r = new FileReader(); r.onload = () => res(r.result); r.onerror = () => rej(r.error); r.readAsDataURL(blob);
});
async function exportieren() {
  // Fotos und Dokumente werden eingebettet; die ganze Datei ist mit dem App-Passwort verschlüsselt
  const dateien = {};
  for (const id of dateiIds(db)) { const b = await dateiHolen(id); if (b) dateien[id] = await alsDataUrl(b); }
  const inhalt = await jsonVer({ ...db, dateien });
  const datei = { format: SICHERUNG_FORMAT, version: 1, schluessel, daten: zuB64(inhalt) };
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(datei)], { type: 'application/json' }));
  a.download = `dguv-v3-sicherung-${new Date().toISOString().slice(0, 10)}.json`;
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
document.getElementById('importFile').addEventListener('change', async e => {
  const f = e.target.files[0]; e.target.value = ''; if (!f || !entsperrt()) return;
  let d;
  try { d = JSON.parse(await f.text()); } catch (err) { return alert('Die Datei ist keine gültige DGUV-V3-Sicherung.'); }
  let inhalt;
  try {
    if (d?.format === SICHERUNG_FORMAT) {
      let key = dek;
      if (d.schluessel?.id !== schluessel.id) {
        const pw = await passwortAbfragen('Passwort der Sicherung',
          'Diese Sicherung wurde mit einem anderen App-Passwort erstellt. Gib das Passwort ein, das beim Erstellen galt.');
        key = await schluesselOeffnen(d.schluessel, pw);
      }
      inhalt = await jsonEnt(vonB64(d.daten), key);
    } else if (Array.isArray(d?.kunden)) inhalt = d;   // ältere, unverschlüsselte Sicherung
    else throw meldung('Die Datei ist keine gültige DGUV-V3-Sicherung.');
  } catch (err) {
    return alert(err.nachricht || 'Die Sicherung konnte nicht entschlüsselt werden. Ist das Passwort richtig?');
  }
  if (!confirm('Die aktuellen Daten werden durch die Sicherung ersetzt. Fortfahren?')) return;
  try {
    const dateien = inhalt.dateien || {}; delete inhalt.dateien;
    for (const [id, url] of Object.entries(dateien)) await dateiPut(id, await (await fetch(url)).blob());
    // alte Drive-Dateien entfernen; die Dateien der Sicherung werden neu (verschlüsselt) hochgeladen
    const alteDriveIds = dateiEintraege(db).map(x => x.driveId).filter(Boolean);
    if (alteDriveIds.length) { cloud.loeschen = [...(cloud.loeschen || []), ...alteDriveIds]; cloudSave(); }
    dateiEintraege(inhalt).forEach(x => delete x.driveId);
    db = migrieren(inhalt); speichern(); location.hash = '#/'; render();
  } catch (err) { alert('Die Sicherung konnte nicht vollständig eingelesen werden.'); }
});

/* ---------- Kunden aus einer Importdatei hinzufügen (ergänzt, ersetzt nichts) ---------- */
const KUNDEN_IMPORT_FORMAT = 'dguv-v3-kunden-import';
const text = (v, max = 500) => String(v ?? '').trim().slice(0, max);
const isoDatum = v => /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : '';
// Nur bekannte Felder übernehmen und überall neue IDs vergeben – so kann eine Datei auch zweimal eingelesen werden
function importKunde(k) {
  if (!text(k?.name) || !Array.isArray(k.gebaeude)) throw new Error('ungültig');
  return {
    id: uid(), name: text(k.name, 200), ort: text(k.ort, 200),
    gebaeude: k.gebaeude.map(g => ({
      id: uid(), name: text(g.name, 200) || 'Ohne Bezeichnung',
      items: (Array.isArray(g.items) ? g.items : []).filter(it => KATS.some(kt => kt.id === it.typ)).map(it => ({
        id: uid(), typ: it.typ, name: text(it.name, 200) || 'Ohne Bezeichnung', standort: text(it.standort, 200),
        letztePruefung: isoDatum(it.letztePruefung),
        intervall: String(Math.min(120, Math.max(1, parseInt(it.intervall, 10) || KATS.find(kt => kt.id === it.typ).intervall))),
        bemerkung: text(it.bemerkung, 2000), maengel: [], dokumente: [],
      })),
    })),
  };
}
document.getElementById('kundenImportFile').addEventListener('change', async e => {
  const f = e.target.files[0]; e.target.value = ''; if (!f || !entsperrt()) return;
  let neu;
  try {
    const d = JSON.parse(await f.text());
    if (d?.format !== KUNDEN_IMPORT_FORMAT || !Array.isArray(d.kunden) || !d.kunden.length) throw new Error();
    neu = d.kunden.map(importKunde);
    neu.forEach(k => { k.zustaendig = aktuellerNutzer()?.id || ''; });
  } catch (err) { return alert('Die Datei ist keine gültige Importdatei für Kunden.'); }
  for (const k of neu) {
    const items = k.gebaeude.flatMap(g => g.items);
    const zahlen = KATS.map(kt => `${items.filter(i => i.typ === kt.id).length} ${kt.name}`).join(', ');
    const umfang = `${k.gebaeude.length} Gebäudeteile, ${zahlen}`;
    const alt = db.kunden.find(x => x.name.trim().toLowerCase() === k.name.toLowerCase());
    let aktion = 'neu';
    if (alt) {
      aktion = await auswahlDialog(`Kunde „${k.name}“ gibt es schon`,
        `Die Importdatei enthält ${umfang}.\n\n„Ersetzen“ baut den Kunden nach der neuen Liste auf. Mängel, Fotos und Dokumente, ` +
        `die du in der App erfasst hast, werden zu den passenden Geräten übernommen – ebenso neuere Prüfdaten aus der App.`,
        [{ wert: 'ersetzen', label: 'Ersetzen', klasse: 'primary' }, { wert: 'neu', label: 'Zusätzlich anlegen' }, { wert: 'abbrechen', label: 'Abbrechen' }]);
    } else if (!confirm(`Kunde „${k.name}“ hinzufügen?\n\n${umfang}\n\nDeine übrigen Kunden bleiben unverändert.`)) aktion = 'abbrechen';
    if (aktion === 'abbrechen') continue;
    if (aktion === 'ersetzen') {
      const b = kundeErsetzen(alt, k);
      db.kunden[db.kunden.indexOf(alt)] = k;
      alert(`Kunde „${k.name}“ wurde nach der neuen Liste aufgebaut.\n\n` +
        `• ${b.uebernommen} Geräte mit Mängeln, Dokumenten oder neuerem Prüfdatum aus der App übernommen` +
        (b.geparkt ? `\n• ${b.geparkt} Geräte mit Mängeln oder Dokumenten passten zu keinem Gerät der neuen Liste – sie stehen im Gebäudeteil „${PARKPLATZ}“` : '') +
        (b.weg ? `\n• ${b.weg} Geräte ohne eigene Einträge, die in der neuen Liste nicht mehr vorkommen, wurden entfernt` : ''));
    } else db.kunden.push(k);
    speichern();
    location.hash = '#/k/' + k.id;
  }
  render();
});

// Bestehenden Kunden durch die neue Liste ersetzen, ohne in der App erfasste Daten zu verlieren
const PARKPLATZ = 'Nicht zugeordnet (alte Liste)';
function kundeErsetzen(alt, neu) {
  neu.id = alt.id; neu.ort ||= alt.ort;
  if (alt.zustaendig !== undefined) neu.zustaendig = alt.zustaendig;
  const ort = (it, g) => (it.standort || g.name || '').trim().toLowerCase();
  const name = it => it.name.trim().toLowerCase();
  const altListe = alt.gebaeude.flatMap(g => g.items.map(it => ({ it, ort: ort(it, g), frei: true })));
  // Ein Gerät mit aufgeklebtem QR-Code zählt auch als „mit Daten“, damit sein Code nicht verloren geht
  const hatDaten = it => (it.maengel || []).length || (it.dokumente || []).length || (it.protokolle || []).length || it.qr;
  const b = { uebernommen: 0, geparkt: 0, weg: 0 };
  const neuListe = neu.gebaeude.flatMap(g => g.items.map(it => ({ it, ort: ort(it, g), treffer: null })));
  // Durchgang 1: gleiches Gerät am gleichen Ort
  for (const n of neuListe) {
    n.treffer = altListe.find(a => a.frei && a.it.typ === n.it.typ && name(a.it) === name(n.it) && a.ort === n.ort) || null;
    if (n.treffer) n.treffer.frei = false;
  }
  // Durchgang 2: übrige Geräte nur zuordnen, wenn der Name auf beiden Seiten eindeutig ist
  for (const n of neuListe.filter(x => !x.treffer)) {
    const passt = x => x.it.typ === n.it.typ && name(x.it) === name(n.it);
    const kandidaten = altListe.filter(a => a.frei && passt(a));
    if (kandidaten.length === 1 && neuListe.filter(x => !x.treffer && passt(x)).length === 1) { n.treffer = kandidaten[0]; n.treffer.frei = false; }
  }
  for (const { it, treffer } of neuListe) {
    if (!treffer) continue;
    const a = treffer.it;
    let geaendert = false;
    if (a.qr) it.qr = a.qr;
    if (hatDaten(a)) { it.maengel = a.maengel || []; it.dokumente = a.dokumente || []; it.protokolle = a.protokolle || []; geaendert = true; }
    if (a.letztePruefung && a.letztePruefung > (it.letztePruefung || '')) { it.letztePruefung = a.letztePruefung; it.intervall = a.intervall; geaendert = true; }
    if (a.bemerkung && !it.bemerkung.includes(a.bemerkung)) it.bemerkung = [it.bemerkung, a.bemerkung].filter(Boolean).join(' · ');
    if (geaendert) b.uebernommen++;
  }
  const rest = altListe.filter(a => a.frei);
  const behalten = rest.filter(a => hatDaten(a.it)).map(a => a.it);
  b.geparkt = behalten.length; b.weg = rest.length - behalten.length;
  if (behalten.length) neu.gebaeude.push({ id: uid(), name: PARKPLATZ, items: behalten });
  return b;
}
/* ---------- QR-Codes an den Geräten ----------
 * Jedes Gerät bekommt bei Bedarf einen festen Zufallscode (it.qr). Im QR-Code steht nur der Link …/#/qr/<code> –
 * keine Kundendaten. Gescannt wird mit der Kamera direkt in der App. Die Bibliotheken liegen im App-Ordner (lib/)
 * und werden erst bei Bedarf geladen: qrcode-generator (MIT, Kazuhiko Arase) und jsQR (Apache-2.0, Cosmo Wolfe).
 */
const QR_FIRMA = 'Hopster & Lambers';
const APP_URL = 'https://ramone2004-design.github.io/dguv-v3-app/';
const skriptLaden = (() => {
  const geladen = {};
  return src => geladen[src] ||= new Promise((ok, fehler) => {
    const s = document.createElement('script');
    s.src = src; s.onload = ok;
    s.onerror = () => { delete geladen[src]; s.remove(); fehler(meldung('Die QR-Funktion konnte nicht geladen werden. Bitte einmal mit Internet öffnen.')); };
    document.head.append(s);
  });
})();
function alleGeraete() { return db.kunden.flatMap(k => k.gebaeude.flatMap(g => g.items.map(it => ({ k, g, it })))); }
function qrCodeVon(it) {
  if (it.qr) return it.qr;
  const zeichen = 'abcdefghjkmnpqrstuvwxyz23456789', vergeben = new Set(alleGeraete().map(x => x.it.qr).filter(Boolean));
  let code;
  do { code = [...crypto.getRandomValues(new Uint8Array(10))].map(b => zeichen[b % zeichen.length]).join(''); } while (vergeben.has(code));
  it.qr = code; speichern();
  return code;
}
const qrLink = code => (location.protocol === 'https:' ? location.origin + location.pathname : APP_URL) + '#/qr/' + code;
function qrSvg(text) {
  const qr = qrcode(0, 'Q');   // Fehlerkorrektur Q: lesbar auch bei Verschmutzung oder Kratzern
  qr.addData(text); qr.make();
  const n = qr.getModuleCount(), r = 4;
  let d = '';
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) d += `M${x + r} ${y + r}h1v1h-1z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n + 2 * r} ${n + 2 * r}" shape-rendering="crispEdges" role="img" aria-label="QR-Code">
    <rect width="100%" height="100%" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
async function qrZeigen(it) {
  try { await skriptLaden('lib/qrcode.js'); } catch (e) { return alert(e.nachricht); }
  const svg = qrSvg(qrLink(qrCodeVon(it)));
  dlg.innerHTML = `<h2>QR-Code: ${esc(it.name)}</h2>
    <div class="qrbild">${svg}<div>${esc(QR_FIRMA)}</div></div>
    <p class="sub">Dieser Code gehört fest zu diesem Gerät und bleibt gleich, auch wenn du es umbenennst. Im Code stehen keine Kundendaten.</p>
    <div class="dlg-actions"><button data-x>Schließen</button><button class="primary" data-druck>Drucken</button></div>`;
  dlg.querySelector('[data-x]').onclick = () => dlg.close();
  dlg.querySelector('[data-druck]').onclick = () => {
    document.getElementById('druck').innerHTML = `<div class="etikett">${svg}<div>${esc(QR_FIRMA)}</div></div>`;
    print();
  };
  dlg.classList.remove('breit');
  dlg.showModal();
}
function viewQr(code) {
  const t = alleGeraete().find(x => x.it.qr && x.it.qr === code);
  if (t) { location.replace(`#/k/${t.k.id}/g/${t.g.id}/${t.it.typ}/${t.it.id}`); return; }
  app.innerHTML = `<div class="head"><h1>QR-Code nicht gefunden</h1></div>
    <div class="empty">Zu diesem QR-Code gibt es auf diesem Gerät keinen Eintrag.<br>
      Vielleicht wurde er auf einem anderen Gerät erstellt und noch nicht über Google Drive abgeglichen – oder das Gerät wurde gelöscht.</div>`;
}
async function qrScannen() {
  if (!entsperrt()) return;
  if (!navigator.mediaDevices?.getUserMedia) return alert('Die Kamera ist in diesem Browser nicht verfügbar.');
  dlg.innerHTML = `<h2>QR-Code scannen</h2>
    <div class="scanfeld"><video playsinline muted></video></div>
    <p class="sub" id="scanInfo">Kamera wird gestartet …</p>
    <div class="dlg-actions"><button data-x>Abbrechen</button></div>`;
  dlg.classList.remove('breit');
  dlg.showModal();
  const info = dlg.querySelector('#scanInfo'), video = dlg.querySelector('video');
  let stream = null, aktiv = true;
  // Kamera in jedem Fall sofort freigeben: Abbrechen, Esc, Treffer, Fehler oder wenn der Dialog anderweitig schließt
  const ende = () => { aktiv = false; stream?.getTracks().forEach(t => t.stop()); stream = null; if (video) video.srcObject = null; };
  dlg.addEventListener('close', ende, { once: true });
  dlg.oncancel = () => { dlg.oncancel = null; ende(); };
  dlg.querySelector('[data-x]').onclick = () => { ende(); dlg.close(); };
  try {
    await skriptLaden('lib/jsQR.js');
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
    if (!aktiv || !dlg.open) return ende();
    video.srcObject = stream;
    await video.play();
    info.textContent = 'Halte die Kamera auf den QR-Code am Gerät.';
    const c = document.createElement('canvas'), ctx = c.getContext('2d', { willReadFrequently: true });
    const schritt = () => {
      if (!aktiv || !dlg.open) return ende();
      if (video.readyState >= 2 && video.videoWidth) {
        const f = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
        c.width = Math.round(video.videoWidth * f); c.height = Math.round(video.videoHeight * f);
        ctx.drawImage(video, 0, 0, c.width, c.height);
        const treffer = jsQR(ctx.getImageData(0, 0, c.width, c.height).data, c.width, c.height, { inversionAttempts: 'dontInvert' });
        if (treffer) {
          // Nur Codes dieser App annehmen – fremde Links werden nie geöffnet
          const m = /#\/qr\/([a-z0-9]{6,20})\s*$/.exec(treffer.data);
          if (m) { ende(); dlg.oncancel = null; dlg.close(); location.hash = '#/qr/' + m[1]; return; }
          info.textContent = 'Das ist kein QR-Code dieser App.';
        }
      }
      setTimeout(schritt, 120);
    };
    schritt();
  } catch (e) {
    ende();
    info.textContent = e.nachricht || (e.name === 'NotAllowedError'
      ? 'Kein Zugriff auf die Kamera. Bitte den Kamerazugriff für diese App in den Einstellungen erlauben.'
      : 'Die Kamera konnte nicht gestartet werden.');
  }
}

function auswahlDialog(titel, text, optionen) {
  return new Promise(res => {
    dlg.innerHTML = `<h2>${esc(titel)}</h2><p class="sub" style="white-space:pre-line">${esc(text)}</p>
      <div class="dlg-actions">${optionen.map((o, i) => `<button class="${o.klasse || ''}" data-i="${i}">${esc(o.label)}</button>`).join('')}</div>`;
    dlg.querySelectorAll('[data-i]').forEach(b => b.onclick = () => { dlg.oncancel = null; dlg.close(); res(optionen[b.dataset.i].wert); });
    dlg.oncancel = () => { dlg.oncancel = null; res('abbrechen'); };
    dlg.classList.remove('breit');
    dlg.showModal();
  });
}

/* ---------- Google Drive: verschlüsselte Daten und Dateien im Ordner "DGUV-V3 App" ---------- */
const CKEY = 'dguv-v3-cloud', TKEY = 'dguv-v3-token', ORDNER = 'DGUV-V3 App';
const DATEN_NAME = 'daten.enc', SCHLUESSEL_NAME = 'schluessel.json';
// cloud = { clientId, folderId, dataId, basis (Stand der letzten Synchronisierung), loeschen: [driveIds], migriert }
// Client-ID des Google-Cloud-Projekts "DGUV-V3 App" (kein Geheimnis; nur für die eingetragenen Adressen gültig)
const STANDARD_CLIENT_ID = '320985002204-p6bduac3buscdah9u36qn995r9i4ha7c.apps.googleusercontent.com';
let cloud = lesenJson(CKEY) || { clientId: STANDARD_CLIENT_ID, loeschen: [] };
function cloudSave() { localStorage.setItem(CKEY, JSON.stringify(cloud)); }
let token = null, tokenBis = 0, syncLaeuft = false, syncNochmal = false, syncTimer, cloudFehler = '';
try {
  const t = JSON.parse(sessionStorage.getItem(TKEY));
  if (t && t.bis > Date.now() + 60000) { token = t.token; tokenBis = t.bis; }
} catch (e) {}
function angemeldet() { return !!token && tokenBis > Date.now() + 30000; }

const cloudBtn = document.getElementById('cloudBtn');
function setStatus(s, text = '') {
  cloudFehler = s === 'fehler' ? text : '';
  cloudBtn.className = 'small ' + s;
  cloudBtn.textContent = { aus: '☁ Cloud einrichten', abgemeldet: '☁ Anmelden', sync: '☁ Synchronisiere …', ok: '☁ Synchron', fehler: '☁ Fehler' }[s];
  cloudBtn.title = text;
}

let gisP;
function gisLaden() {
  return gisP ||= new Promise((res, rej) => {
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.onload = res;
    s.onerror = () => { gisP = null; rej(new Error('Google-Anmeldung konnte nicht geladen werden (keine Internetverbindung?).')); };
    document.head.append(s);
  });
}
async function anmelden() {
  await gisLaden();
  const r = await new Promise((res, rej) => {
    google.accounts.oauth2.initTokenClient({
      client_id: cloud.clientId,
      scope: 'https://www.googleapis.com/auth/drive.file',   // nur Dateien, die diese App selbst angelegt hat
      callback: res,
      error_callback: e => rej(new Error(e.message || 'Anmeldung abgebrochen.')),
    }).requestAccessToken();
  });
  if (r.error) throw new Error(r.error_description || r.error);
  token = r.access_token; tokenBis = Date.now() + r.expires_in * 1000;
  sessionStorage.setItem(TKEY, JSON.stringify({ token, bis: tokenBis }));
}

async function drive(pfad, opt = {}) {
  if (!angemeldet()) throw new Error('abgemeldet');
  const r = await fetch('https://www.googleapis.com' + pfad, { ...opt, headers: { Authorization: 'Bearer ' + token, ...(opt.headers || {}) } });
  if (r.status === 401) { token = null; sessionStorage.removeItem(TKEY); throw new Error('abgemeldet'); }
  if (!r.ok) { const e = new Error('Google Drive meldet Fehler ' + r.status + '.'); e.status = r.status; throw e; }
  return r;
}
async function driveJson(pfad, opt) { return (await drive(pfad, opt)).json(); }
// Neue Datei anlegen (ohne id) oder bestehende ersetzen (mit id)
async function driveUpload(blob, meta, id) {
  const ziel = `/upload/drive/v3/files${id ? '/' + id : ''}`, method = id ? 'PATCH' : 'POST';
  if (blob.size < 4.5e6) {
    const f = new FormData();
    f.append('metadata', new Blob([JSON.stringify(meta)], { type: 'application/json' }));
    f.append('file', blob);
    return driveJson(`${ziel}?uploadType=multipart&fields=id`, { method, body: f });
  }
  // Große Dateien: zweistufiger Upload
  const start = await drive(`${ziel}?uploadType=resumable&fields=id`, { method, body: JSON.stringify(meta),
    headers: { 'Content-Type': 'application/json; charset=UTF-8', 'X-Upload-Content-Type': meta.mimeType || 'application/octet-stream' } });
  const r = await fetch(start.headers.get('Location'), { method: 'PUT', body: blob });
  if (!r.ok) throw new Error('Upload fehlgeschlagen (' + r.status + ').');
  return r.json();
}
const binaer = bytes => new Blob([bytes], { type: 'application/octet-stream' });

async function ordnerSichern() {
  if (cloud.folderId) {
    try { if (!(await driveJson(`/drive/v3/files/${cloud.folderId}?fields=id,trashed`)).trashed) return; }
    catch (e) { if (e.status !== 404) throw e; }
    cloud.folderId = cloud.dataId = null;
  }
  const q = encodeURIComponent(`name='${ORDNER}' and mimeType='application/vnd.google-apps.folder' and trashed=false`);
  const gefunden = (await driveJson(`/drive/v3/files?q=${q}&fields=files(id)`)).files[0];
  cloud.folderId = gefunden?.id || (await driveJson('/drive/v3/files?fields=id', { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: ORDNER, mimeType: 'application/vnd.google-apps.folder' }) })).id;
  cloudSave();
}
async function dateiImOrdner(name, felder = 'id,appProperties') {
  const q = encodeURIComponent(`name='${name}' and '${cloud.folderId}' in parents and trashed=false`);
  return (await driveJson(`/drive/v3/files?q=${q}&fields=files(${felder})`)).files[0] || null;
}
// Den passwortgeschützten Schlüssel in Drive ablegen bzw. mit dem dortigen abgleichen
async function schluesselAbgleichen() {
  const neuHochladen = () => driveUpload(new Blob([JSON.stringify(schluessel)], { type: 'application/json' }),
    { name: SCHLUESSEL_NAME, parents: [cloud.folderId], mimeType: 'application/json' });
  const f = await dateiImOrdner(SCHLUESSEL_NAME, 'id');
  if (!f) { await neuHochladen(); return; }
  const fern = await driveJson(`/drive/v3/files/${f.id}?alt=media`);
  if (fern.id !== schluessel.id) {
    throw new Error('In Google Drive liegen Daten, die mit einem anderen App-Passwort verschlüsselt sind. ' +
      'Dieses Gerät wird deshalb nicht abgeglichen.');
  }
  if ((fern.geaendert || 0) > (schluessel.geaendert || 0)) {
    schluessel = fern; localStorage.setItem(SKEY, JSON.stringify(fern));          // Passwort wurde woanders geändert
  } else if ((schluessel.geaendert || 0) > (fern.geaendert || 0)) {
    await neuHochladen();                                                          // Passwort wurde hier geändert:
    await drive(`/drive/v3/files/${f.id}`, { method: 'DELETE' });                  // alte Fassung ganz entfernen
  }
}
// Einmalig: unverschlüsselte Altdaten in Drive durch verschlüsselte ersetzen
async function altdatenMigrieren() {
  cloud.loeschen ||= [];
  const alt = await dateiImOrdner('daten.json', 'id');
  if (alt) {
    if (!db.kunden.length) db = migrieren(await driveJson(`/drive/v3/files/${alt.id}?alt=media`));
    cloud.loeschen.push(alt.id);
  }
  for (const f of dateiEintraege(db)) {
    if (!f.driveId) continue;
    const rec = await dateiRoh(f.id);
    if (!rec) {
      try {
        const blob = await (await drive(`/drive/v3/files/${f.driveId}?alt=media`)).blob();
        await dateiPut(f.id, blob); f.typ ||= blob.type;
      } catch (e) { if (e.status !== 404) throw e; }
    } else f.typ ||= rec instanceof Blob ? rec.type : rec.typ;
    cloud.loeschen.push(f.driveId);
    delete f.driveId;
  }
  cloud.dataId = null; cloud.basis = 0; cloud.migriert = true;
  db.stand = Math.max(Date.now(), (db.stand || 0) + 1);
  await speichernRoh(); cloudSave(); render();
}
// Stand der Daten in Drive: { id, stand } oder null, wenn noch nichts hochgeladen wurde
async function fernStand() {
  const lesen = f => ({ id: f.id, stand: Number(f.appProperties?.stand) || 0 });
  if (cloud.dataId) {
    try { const f = await driveJson(`/drive/v3/files/${cloud.dataId}?fields=id,trashed,appProperties`); if (!f.trashed) return lesen(f); }
    catch (e) { if (e.status !== 404) throw e; }
  }
  const f = await dateiImOrdner(DATEN_NAME);
  cloud.dataId = f?.id || null;
  return f ? lesen(f) : null;
}
async function dateienHochladen() {
  for (const f of dateiEintraege(db)) {
    if (f.driveId) continue;
    let rec = await dateiRoh(f.id);
    if (rec instanceof Blob) { await dateiPut(f.id, rec); rec = await dateiRoh(f.id); }
    if (!rec) continue;
    // Dateiname in Drive verrät nichts über den Inhalt; der Inhalt ist verschlüsselt
    f.driveId = (await driveUpload(binaer(rec.daten), { name: `${f.id}.bin`, parents: [cloud.folderId], mimeType: 'application/octet-stream' })).id;
    speichernRoh();
  }
}

/* --- Zusammenführen: Mehrere Geräte dürfen gleichzeitig arbeiten ---
 * Verglichen werden drei Stände: der zuletzt gemeinsam abgeglichene (Basis), der dieses Geräts und der in Drive.
 * Was nur auf einer Seite geändert wurde, wird übernommen – Einträge mit eigener Kennung (Kunden, Geräte, Mängel,
 * Fotos, Protokolle, Nutzer …) einzeln, auch neu angelegte und gelöschte. Nur wenn auf beiden Geräten genau dasselbe
 * Feld unterschiedlich geändert wurde, gilt der Stand dieses Geräts.
 */
const gleich = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const istObjekt = o => !!o && typeof o === 'object' && !Array.isArray(o);
const idListe = a => Array.isArray(a) && a.every(x => istObjekt(x) && typeof x.id === 'string');
function zusammenfuehren(basis, lokal, fern, konflikte, pfad = '') {
  if (gleich(lokal, fern)) return lokal;
  if (gleich(basis, lokal)) return fern;      // nur in Drive geändert
  if (gleich(basis, fern)) return lokal;      // nur hier geändert
  if (istObjekt(lokal) && istObjekt(fern)) {
    const b = istObjekt(basis) ? basis : {}, out = {};
    for (const k of new Set([...Object.keys(fern), ...Object.keys(lokal)])) {
      if (k in lokal && k in fern) out[k] = zusammenfuehren(b[k], lokal[k], fern[k], konflikte, pfad + '.' + k);
      // nur auf einer Seite vorhanden: neu angelegt oder dort geändert → behalten; auf der anderen Seite gelöscht → weg
      else if (k in lokal) { if (!(k in b) || !gleich(b[k], lokal[k])) out[k] = lokal[k]; }
      else if (!(k in b) || !gleich(b[k], fern[k])) out[k] = fern[k];
    }
    return out;
  }
  if (idListe(lokal) && idListe(fern)) {
    const bm = new Map((idListe(basis) ? basis : []).map(x => [x.id, x]));
    const lm = new Map(lokal.map(x => [x.id, x])), fernIds = new Set(fern.map(x => x.id)), out = [];
    for (const f of fern) {
      const l = lm.get(f.id), b = bm.get(f.id);
      if (l) out.push(zusammenfuehren(b, l, f, konflikte, `${pfad}[${f.id}]`));
      else if (!b || !gleich(b, f)) out.push(f);   // hier gelöscht, dort aber geändert → behalten
    }
    for (const l of lokal) {
      if (fernIds.has(l.id)) continue;
      const b = bm.get(l.id);
      if (!b || !gleich(b, l)) out.push(l);
    }
    return out;
  }
  if (Array.isArray(lokal) && Array.isArray(fern) && lokal.length === fern.length) {   // feste Listen, z. B. Prüfpunkte
    const b = Array.isArray(basis) && basis.length === lokal.length ? basis : [];
    return lokal.map((x, i) => zusammenfuehren(b[i], x, fern[i], konflikte, `${pfad}[${i}]`));
  }
  konflikte.push(pfad);
  return lokal;
}
// Stand der letzten Synchronisierung – verschlüsselt wie alle Dateien, nur auf diesem Gerät
const BASIS_ID = '__basis';
async function basisLaden() {
  if (!cloud.basis) return null;
  try { const b = await dateiGet(BASIS_ID); return b ? JSON.parse(await b.text()) : null; } catch (e) { return null; }
}
const basisSichern = text => dateiPut(BASIS_ID, new Blob([text], { type: 'application/json' }));
function hinweis(text) {
  document.querySelector('.toast')?.remove();
  const t = Object.assign(document.createElement('div'), { className: 'toast', textContent: text });
  t.setAttribute('role', 'status');
  t.onclick = () => t.remove();
  document.body.append(t);
  setTimeout(() => t.remove(), 9000);
}
// Fremde Änderungen anzeigen, ohne eine gerade laufende Eingabe zu stören
function neuZeichnen() {
  const a = document.activeElement;
  if (a && app.contains(a) && a.matches('input, textarea, select')) { nutzerKnopf(); return; }
  render();
}

function syncPlanen() { clearTimeout(syncTimer); if (cloud.clientId && entsperrt()) syncTimer = setTimeout(sync, 1500); }
async function sync() {
  if (!entsperrt()) return;
  if (!cloud.clientId) return setStatus('aus');
  if (!angemeldet()) return setStatus('abgemeldet', 'Zum Synchronisieren bei Google anmelden');
  if (syncLaeuft) { syncNochmal = true; return; }
  syncLaeuft = true; setStatus('sync');
  // Solange ein Eingabefenster offen ist, keine fremden Änderungen einspielen – es hält noch Verweise auf die Daten
  const spaeter = () => { clearTimeout(syncTimer); syncTimer = setTimeout(sync, 4000); };
  try {
    await ordnerSichern();
    await schluesselAbgleichen();
    if (!cloud.migriert) await altdatenMigrieren();
    const fern = await fernStand();
    if (fern && fern.stand !== (cloud.basis || 0)) {
      if (dlg.open) return spaeter();
      const fernText = td.decode(await entschluesseln(await (await drive(`/drive/v3/files/${fern.id}?alt=media`)).arrayBuffer()));
      const basis = await basisLaden();
      if (!entsperrt()) return;
      if (dlg.open) return spaeter();
      // ab hier ohne Warten, damit keine Eingabe dazwischenkommt
      const vorher = dateiIds(db), fernDb = JSON.parse(fernText);
      const lokalNeu = (db.stand || 0) !== (cloud.basis || 0) && (db.kunden.length || nutzerListe().length);
      const konflikte = [];
      if (!lokalNeu) { db = migrieren(fernDb); db.stand = fern.stand; }
      else {
        const lokal = JSON.parse(JSON.stringify(db));
        [basis, lokal, fernDb].forEach(o => { if (o) delete o.stand; });
        db = migrieren(zusammenfuehren(basis, lokal, fernDb, konflikte));
        db.stand = Math.max(Date.now(), fern.stand + 1);   // das Ergebnis muss danach hochgeladen werden
      }
      const nachher = new Set(dateiIds(db));
      speichernRoh();
      dateiDel(vorher.filter(id => !nachher.has(id))).catch(() => {});   // auf dem anderen Gerät gelöschte Fotos/Dokumente
      cloud.basis = fern.stand; cloudSave();
      await basisSichern(fernText);
      neuZeichnen();
      if (konflikte.length) hinweis(`Änderungen von einem anderen Gerät wurden übernommen. ${konflikte.length === 1 ? 'Ein Feld wurde' : konflikte.length + ' Felder wurden'} ` +
        'auf beiden Geräten gleichzeitig geändert – dort gilt der Stand dieses Geräts.');
    }
    if (!fern || (db.stand || 0) !== (cloud.basis || 0)) {
      await dateienHochladen();
      // Hat inzwischen ein anderes Gerät hochgeladen, erst dessen Stand einarbeiten – sonst ginge er verloren
      const jetzt = await fernStand();
      if ((jetzt ? jetzt.stand : null) !== (fern ? fern.stand : null)) { syncNochmal = true; return; }
      if (!entsperrt()) return;
      if (!db.stand) db.stand = Date.now();
      const text = JSON.stringify(db), stand = db.stand;
      await speichernRoh();
      const meta = { name: DATEN_NAME, mimeType: 'application/octet-stream', appProperties: { stand: String(stand) } };
      if (!jetzt) meta.parents = [cloud.folderId];
      cloud.dataId = (await driveUpload(binaer(await verschluesseln(te.encode(text))), meta, jetzt?.id)).id;
      await basisSichern(text);
      cloud.basis = stand; cloudSave();
    }
    for (const id of [...(cloud.loeschen || [])]) {
      try { await drive(`/drive/v3/files/${id}`, { method: 'DELETE' }); } catch (e) { if (e.status !== 404) throw e; }
      cloud.loeschen = cloud.loeschen.filter(x => x !== id); cloudSave();
    }
    setStatus('ok', 'Zuletzt synchronisiert: ' + new Date().toLocaleTimeString('de-DE'));
  } catch (e) {
    if (!entsperrt()) setStatus(angemeldet() ? 'ok' : 'abgemeldet');   // während des Abgleichs gesperrt
    else if (e.message === 'abgemeldet') setStatus('abgemeldet', 'Anmeldung abgelaufen – bitte erneut anmelden');
    else setStatus('fehler', e instanceof TypeError ? 'Keine Verbindung zu Google Drive.' : e.message);
  } finally {
    syncLaeuft = false;
    if (syncNochmal) { syncNochmal = false; sync(); }
  }
}

async function anmeldenUndSync() {
  try { await anmelden(); await sync(); }
  catch (e) { setStatus('fehler', e.message); cloudDialog(); }
}
cloudBtn.onclick = () => (cloud.clientId && !angemeldet()) ? anmeldenUndSync() : cloudDialog();
document.getElementById('lockBtn').onclick = sperren;
document.getElementById('scanBtn').onclick = qrScannen;
document.getElementById('nutzerBtn').onclick = nutzerMenue;

function cloudDialog() {
  const an = angemeldet();
  const statusText = !cloud.clientId ? 'Noch nicht eingerichtet. Daten und Dateien liegen nur auf diesem Gerät.'
    : cloudFehler ? 'Fehler: ' + cloudFehler
    : an ? 'Verbunden. Änderungen werden verschlüsselt im Drive-Ordner „' + ORDNER + '“ gesichert.'
    : 'Eingerichtet, aber nicht angemeldet.';
  dlg.innerHTML = `<h2>Google Drive</h2>
    <p class="sub">${esc(statusText)}</p>
    <label>Google Client-ID<input id="cid" value="${esc(cloud.clientId || STANDARD_CLIENT_ID)}" placeholder="….apps.googleusercontent.com" autocomplete="off"></label>
    <div class="dlg-actions">
      ${cloud.clientId ? '<button class="danger" data-trennen>Trennen</button>' : ''}
      <button data-close>Schließen</button>
      <button class="primary" data-los>${an ? 'Jetzt synchronisieren' : 'Mit Google anmelden'}</button>
    </div>`;
  dlg.querySelector('[data-close]').onclick = () => dlg.close();
  dlg.querySelector('[data-los]').onclick = () => {
    const cid = dlg.querySelector('#cid').value.trim();
    if (!cid.endsWith('.apps.googleusercontent.com')) return alert('Das sieht nicht nach einer Client-ID aus. Sie endet auf „.apps.googleusercontent.com“.');
    if (cid !== cloud.clientId) { cloud = { clientId: cid, loeschen: [], migriert: cloud.migriert }; token = null; sessionStorage.removeItem(TKEY); cloudSave(); }
    dlg.close();
    angemeldet() ? sync() : anmeldenUndSync();
  };
  const trennen = dlg.querySelector('[data-trennen]');
  if (trennen) trennen.onclick = () => {
    if (!confirm('Verbindung zu Google Drive trennen? Die Daten bleiben auf diesem Gerät und im Drive-Ordner erhalten.')) return;
    cloud = { migriert: cloud.migriert }; cloudSave(); token = null; sessionStorage.removeItem(TKEY); setStatus('aus'); dlg.close();
  };
  dlg.classList.remove('breit');
  dlg.showModal();
}

// Beim Zurückkehren in die App: nach längerer Pause sperren, sonst mit Drive abgleichen
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !entsperrt()) return;
  if (sperrzeitAbgelaufen()) sperren(); else if (angemeldet()) sync();
});
if (cloud.clientId) gisLaden().catch(() => {});
setStatus(cloud.clientId ? (angemeldet() ? 'ok' : 'abgemeldet') : 'aus');

render();

// Installierbare App (PWA): Service Worker für den Offline-Start anmelden
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
