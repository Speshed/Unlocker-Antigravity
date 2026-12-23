'use strict';
/**
 * Update Analyzer & Auto-Adapter for Unlocker-Antigravity.
 *
 * Usage:
 *   node tools/inspect_update.js [path-to-antigravity-dir-or-exe] [--auto-add] [--report <file>]
 *
 * What it does:
 *   1. Locates the official Antigravity PE binary (language_server / agy.exe) from the given path
 *      or standard Windows install directories.
 *   2. Checks whether the current core (lib/pe-unlock.js + lib/binary-utils.js) already matches.
 *   3. If the current core fails after a Google update:
 *      - Scans Go .gopclntab for ALL auth/region/tier/eligibility/onboard functions.
 *      - Runs the existing fail-closed x86-64 / ARM64 branch analyzer on every discovered function.
 *      - If Google only renamed the function and a single clean candidate matches, can automatically
 *        append it to REGION_FUNC_CANDIDATES in lib/binary-utils.js (with .bak backup) and re-verify.
 *      - Otherwise writes a compact diagnostic report (update_report.txt) with candidate symbols,
 *        string hits, and capped hex dumps so the core signature can be updated quickly.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');

const ROOT_DIR = path.resolve(__dirname, '..');
const BINARY_UTILS_PATH = path.join(ROOT_DIR, 'lib', 'binary-utils.js');
const peUnlock = require('../lib/pe-unlock');
const binUtils = require('../lib/binary-utils');

const SYMBOL_KEYWORDS = [
  'authclient',
  'freetier',
  'free_tier',
  'eligibility',
  'ineligible',
  'allowedtier',
  'validateandonboard',
  'onboardaccount',
  'region',
  'geoblock',
  'country',
  'userlocation',
];

const STRING_PROBES = [
  'free-tier',
  'ineligibleTiers',
  'allowedTiers',
  'User location is not supported',
  'checkFreeTierEligibility',
  'ValidateAndOnboardAccount',
];

function parseArgs(argv) {
  const opts = {
    inputPath: '',
    autoAdd: false,
    reportPath: path.join(ROOT_DIR, 'update_report.txt'),
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--auto-add') {
      opts.autoAdd = true;
    } else if (a === '--report' && i + 1 < argv.length) {
      opts.reportPath = path.resolve(argv[++i]);
    } else if (!a.startsWith('--') && !opts.inputPath) {
      opts.inputPath = a.replace(/^["']|["']$/g, '').trim();
    }
  }
  return opts;
}

function getDefaultOfficialDirs() {
  const localApp = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const progFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const home = os.homedir();
  return [
    path.join(localApp, 'Programs', 'Antigravity'),
    path.join(localApp, 'Programs', 'Antigravity IDE'),
    path.join(localApp, 'Antigravity'),
    path.join(progFiles, 'Antigravity'),
    path.join(progFiles, 'Antigravity IDE'),
    path.join(home, '.gemini', 'bin', 'agy.exe'),
  ];
}

function findBinaryRecursively(dirPath, maxDepth = 6) {
  const matches = [];
  function walk(cur, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        if (ent.name === 'node_modules' || ent.name === '.git') continue;
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        const low = ent.name.toLowerCase();
        if (low.endsWith('.exe') && (low.includes('language_server') || low === 'agy.exe')) {
          matches.push(full);
        }
      }
    }
  }
  walk(dirPath, 0);
  return matches;
}

function resolveTargetBinary(userInput) {
  const candidates = [];
  if (userInput) {
    candidates.push(path.resolve(userInput));
  } else {
    candidates.push(...getDefaultOfficialDirs());
  }

  for (const cand of candidates) {
    if (!fs.existsSync(cand)) continue;
    const st = fs.statSync(cand);
    if (st.isFile()) {
      return { binaryPath: cand, sourcePath: cand, viaFallbackWalk: false };
    }
    if (st.isDirectory()) {
      const resolved = peUnlock.resolveWindowsDesktopLanguageServerPath(cand);
      if (resolved && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
        return { binaryPath: resolved, sourcePath: cand, viaFallbackWalk: false };
      }
      const walked = findBinaryRecursively(cand);
      if (walked.length > 0) {
        return { binaryPath: walked[0], sourcePath: cand, viaFallbackWalk: true, allWalked: walked };
      }
    }
  }
  return null;
}

function scanAllGoSymbols(buf, pe) {
  const minLC = pe.arch === 'arm64' ? 0x04 : 0x01;
  const magics = [
    Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
    Buffer.from([0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
  ];

  for (const pat of magics) {
    let pos = 0;
    while (pos >= 0 && pos < buf.length) {
      const i = buf.indexOf(pat, pos);
      if (i < 0) break;
      pos = i + 4;
      if (i + 72 > buf.length) continue;

      const nfunc = Number(buf.readBigUInt64LE(i + 8));
      const textStart = Number(buf.readBigUInt64LE(i + 24));
      const fnOff = Number(buf.readBigUInt64LE(i + 32));
      const pclnOff = Number(buf.readBigUInt64LE(i + 64));

      if (!(nfunc >= 1 && nfunc < 5000000)) continue;
      const functab = i + pclnOff;
      const fnname = i + fnOff;
      if (pclnOff <= 0 || fnOff <= 0 || functab + (nfunc + 1) * 8 > buf.length || fnname >= buf.length) {
        continue;
      }

      const base = peUnlock.resolvePeGoTextBase(buf, pe, i, textStart, { nfunc, fnOff, pclnOff });
      const matched = [];
      let validNames = 0;

      for (let k = 0; k < nfunc; k++) {
        const entryOff = buf.readUInt32LE(functab + k * 8);
        const funcOff = buf.readUInt32LE(functab + k * 8 + 4);
        const fo = functab + funcOff;
        if (fo + 8 > buf.length) continue;
        const nameOff = buf.readInt32LE(fo + 4);
        if (nameOff < 0 || fnname + nameOff >= buf.length) continue;
        const name = binUtils.readCString(buf, fnname + nameOff);
        if (name) validNames++;

        const low = name.toLowerCase();
        if (SYMBOL_KEYWORDS.some((kw) => low.includes(kw))) {
          const nextEntryOff = buf.readUInt32LE(functab + (k + 1) * 8);
          const size = nextEntryOff > entryOff ? nextEntryOff - entryOff : 0;
          matched.push({
            name,
            entryOff,
            nextEntryOff,
            size,
            fnStart: base.goTextOff + entryOff,
            fnEnd: base.goTextOff + nextEntryOff,
            fnVA: (base.goTextVA || 0) + entryOff,
          });
        }
      }

      if (validNames > 50) {
        return {
          foundPcln: true,
          pclnOff: i,
          nfunc,
          goTextOff: base.goTextOff,
          goTextVA: base.goTextVA || 0,
          goTextSource: base.source || 'unknown',
          matched,
        };
      }
    }
  }

  return { foundPcln: false, matched: [] };
}

function scoreSymbolRelevance(name) {
  const low = name.toLowerCase();
  let score = 0;
  if (low.includes('checkfreetiereligibility')) score += 100;
  if (low.includes('validateandonboard')) score += 90;
  if (low.includes('freetier') || low.includes('free_tier')) score += 70;
  if (low.includes('eligibility')) score += 60;
  if (low.includes('ineligible')) score += 55;
  if (low.includes('authclient')) score += 45;
  if (low.includes('onboard')) score += 35;
  if (low.includes('region') || low.includes('country') || low.includes('geoblock')) score += 25;
  if (low.includes('tier')) score += 20;
  // Deprioritize compiler/runtime wrappers and stdlib
  if (low.startsWith('runtime.') || low.startsWith('type:') || low.startsWith('go:')) score -= 100;
  if (low.includes('.func')) score -= 5;
  return score;
}

function extractShortSuffix(fullName) {
  const idx = fullName.lastIndexOf('/');
  return idx >= 0 ? fullName.slice(idx + 1) : fullName;
}

function addCandidateToBinaryUtils(newSuffix) {
  const content = fs.readFileSync(BINARY_UTILS_PATH, 'utf8');
  if (content.includes(`'${newSuffix}'`) || content.includes(`"${newSuffix}"`)) {
    return { added: false, reason: 'already_present' };
  }
  const re = /(const\s+REGION_FUNC_CANDIDATES\s*=\s*\[\s*\n)([\s\S]*?)(\n\];)/;
  const m = content.match(re);
  if (!m) {
    throw new Error('Could not locate REGION_FUNC_CANDIDATES array in lib/binary-utils.js');
  }
  const backupPath = BINARY_UTILS_PATH + '.bak';
  fs.writeFileSync(backupPath, content, 'utf8');
  const updated = content.replace(re, `$1  '${newSuffix}',\n$2$3`);
  fs.writeFileSync(BINARY_UTILS_PATH, updated, 'utf8');
  return { added: true, backupPath };
}

function formatHexDump(buf, startOff, maxBytes = 2048) {
  const end = Math.min(buf.length, startOff + maxBytes);
  const lines = [];
  for (let off = startOff; off < end; off += 16) {
    const slice = buf.subarray(off, Math.min(end, off + 16));
    const hex = Array.from(slice, (b) => b.toString(16).padStart(2, '0')).join(' ');
    lines.push(`0x${off.toString(16).padStart(8, '0')}: ${hex}`);
  }
  return lines.join('\n');
}

function askYesNo(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question(question, (ans) => {
      rl.close();
      const s = String(ans || '').trim().toLowerCase();
      resolve(s === 'y' || s === 'yes' || s === 'д' || s === 'да');
    });
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  console.log('============================================================');
  console.log('  Анализатор обновлений Unlocker-Antigravity');
  console.log('============================================================\n');

  const resolved = resolveTargetBinary(opts.inputPath);
  if (!resolved) {
    console.error('[ERROR] Не удалось найти файл language_server / Antigravity.');
    if (opts.inputPath) {
      console.error(`        Проверенный путь: ${opts.inputPath}`);
    } else {
      console.error('        Стандартные пути Windows проверены — Antigravity там не найден.');
    }
    console.error('\nУкажите путь к папке установленного официального Antigravity или к файлу language_server_windows_x64.exe.');
    process.exit(1);
  }

  console.log(`[INFO] Найден бинарник: ${resolved.binaryPath}`);
  if (resolved.viaFallbackWalk) {
    console.log('[WARN] Бинарник найден по нестандартному пути (Google мог переместить language_server внутри папки!).');
    console.log('       При необходимости нужно обновить WINDOWS_LS_BINARY_CANDIDATES в lib/pe-unlock.js.');
  }

  // Step 1: Test current core
  console.log('\n[1/3] Проверяю совместимость с текущим ядром...');
  const currentRes = peUnlock.analyzePeRegionUnlock(resolved.binaryPath);
  if (currentRes.ok) {
    console.log('[OK] Текущее ядро ПОЛНОСТЬЮ СОВМЕСТИМО с этой версией Antigravity!');
    console.log(`     Архитектура : ${currentRes.arch}`);
    console.log(`     Функция     : ${currentRes.fnName}`);
    console.log(`     Статус      : ${currentRes.status}`);
    console.log(`     Смещение    : 0x${currentRes.branchOffset.toString(16)} (${currentRes.branchLength} байт)`);
    console.log('\nПравить ядро не нужно — просто запустите 2_unlock_and_update.bat.');
    process.exit(0);
  }

  console.log(`[WARN] Текущее ядро не смогло сматчить бинарник:`);
  console.log(`       Код   : ${currentRes.code || currentRes.status}`);
  console.log(`       Причина: ${currentRes.error || 'unknown'}`);

  // Step 2: Deep scan of PE & Go .gopclntab
  console.log('\n[2/3] Сканирую таблицу символов Go (.gopclntab) на новые функции...');
  const buf = fs.readFileSync(resolved.binaryPath);
  const sha256 = binUtils.sha256Buffer(buf);
  const pe = peUnlock.parsePe64(buf);
  const scan = scanAllGoSymbols(buf, pe);

  if (!scan.foundPcln) {
    console.error('[ERROR] Не удалось найти .gopclntab в бинарнике (возможно, бинарник сжат/упакован или переписан не на Go).');
    process.exit(2);
  }

  console.log(`[INFO] Архитектура: ${pe.arch} | Всего Go-функций: ${scan.nfunc} | Похожих на auth/region: ${scan.matched.length}`);

  const textFileEnd = Math.min(buf.length, pe.textOff + Math.max(pe.textSize, pe.textRawSize));
  const autoMatches = [];
  const analyzedSymbols = [];

  for (const fn of scan.matched) {
    const fnStart = Math.max(pe.textOff, fn.fnStart);
    const fnEnd = Math.min(textFileEnd, fn.fnEnd);
    const relScore = scoreSymbolRelevance(fn.name);
    let analysis = null;
    if (fnEnd > fnStart + 24 && fnEnd - fnStart < 2 * 1024 * 1024) {
      analysis =
        pe.arch === 'arm64'
          ? binUtils.analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name)
          : binUtils.analyzeX64RegionInRange(buf, fnStart, fnEnd, fn.name);
      if (analysis.ok) {
        autoMatches.push({ fn, analysis, suffix: extractShortSuffix(fn.name) });
      }
    }
    analyzedSymbols.push({ fn, score: relScore, analysis });
  }

  // Step 3: Auto-adapt if a unique clean function match was found
  if (autoMatches.length === 1) {
    const hit = autoMatches[0];
    console.log('\n[3/3] НАЙДЕНО АВТО-РЕШЕНИЕ!');
    console.log('      Google просто переименовал функцию, а сама логика проверки осталась прежней.');
    console.log(`      Новая функция : ${hit.fn.name}`);
    console.log(`      Короткое имя  : ${hit.suffix}`);
    console.log(`      Смещение ветки: 0x${hit.analysis.branchOffset.toString(16)} (${hit.analysis.status})`);

    let shouldApply = opts.autoAdd;
    if (!shouldApply && process.stdin.isTTY) {
      shouldApply = await askYesNo(`\nДобавить '${hit.suffix}' в lib/binary-utils.js автоматически? (y/n): `);
    }

    if (shouldApply) {
      const upd = addCandidateToBinaryUtils(hit.suffix);
      if (upd.added) {
        console.log(`[OK] Добавлено в lib/binary-utils.js (резервная копия: ${upd.backupPath}).`);
      } else {
        console.log(`[INFO] Имя '${hit.suffix}' уже присутствует в lib/binary-utils.js.`);
      }
      // Reload fresh module to verify
      delete require.cache[require.resolve('../lib/binary-utils')];
      delete require.cache[require.resolve('../lib/pe-unlock')];
      const freshPe = require('../lib/pe-unlock');
      const verify = freshPe.analyzePeRegionUnlock(resolved.binaryPath);
      if (verify.ok) {
        console.log('[OK] Повторная проверка ПРОЙДЕНА! Теперь запустите 2_unlock_and_update.bat.');
        process.exit(0);
      } else {
        console.log(`[WARN] Повторная проверка вернула: ${verify.code} — ${verify.error}`);
      }
    }
  } else if (autoMatches.length > 1) {
    console.log(`\n[WARN] Найдено несколько (${autoMatches.length}) подходящих функций — авто-добавление отключено ради безопасности:`);
    for (const h of autoMatches) {
      console.log(`       - ${h.fn.name} (branch 0x${h.analysis.branchOffset.toString(16)})`);
    }
  } else {
    console.log('\n[3/3] Автоматический паттерн не совпал (вероятно, Google изменил внутреннюю логику функции).');
  }

  // Generate compact diagnostic report for AI / manual signature update
  const stringHits = [];
  for (const probe of STRING_PROBES) {
    const b = Buffer.from(probe, 'utf8');
    const offsets = [];
    let p = 0;
    while (offsets.length < 5) {
      const idx = buf.indexOf(b, p);
      if (idx < 0) break;
      offsets.push(`0x${idx.toString(16)}`);
      p = idx + b.length;
    }
    stringHits.push({ probe, count: offsets.length, sampleOffsets: offsets });
  }

  analyzedSymbols.sort((a, b) => b.score - a.score || b.fn.size - a.fn.size);
  const topSymbols = analyzedSymbols.filter((x) => x.score > 0).slice(0, 40);
  const dumpTargets = analyzedSymbols.filter((x) => x.score >= 45 && x.fn.size >= 32).slice(0, 4);

  const lines = [];
  lines.push('=== UNLOCKER-ANTIGRAVITY UPDATE DIAGNOSTIC REPORT ===');
  lines.push(`Generated      : ${new Date().toISOString()}`);
  lines.push(`Binary path    : ${resolved.binaryPath}`);
  lines.push(`Fallback walk  : ${resolved.viaFallbackWalk}`);
  lines.push(`File size      : ${buf.length} bytes`);
  lines.push(`SHA-256        : ${sha256}`);
  lines.push(`PE arch        : ${pe.arch}`);
  lines.push(`PE .text off   : 0x${pe.textOff.toString(16)} (size 0x${pe.textSize.toString(16)})`);
  lines.push(`Go .gopclntab  : 0x${scan.pclnOff.toString(16)} (nfunc=${scan.nfunc}, textSource=${scan.goTextSource})`);
  lines.push(`Current result : ${currentRes.code || currentRes.status} — ${currentRes.error || ''}`);
  lines.push('');
  lines.push('--- STRING PROBES ---');
  for (const sh of stringHits) {
    lines.push(`${sh.probe}: ${sh.count > 0 ? sh.sampleOffsets.join(', ') : 'NOT FOUND'}`);
  }
  lines.push('');
  lines.push(`--- TOP CANDIDATE GO SYMBOLS (${topSymbols.length}) ---`);
  for (const item of topSymbols) {
    const st = item.analysis ? `${item.analysis.ok ? 'MATCH' : item.analysis.code || item.analysis.status}` : 'skip';
    lines.push(
      `[score=${item.score}] ${item.fn.name} | off=0x${item.fn.fnStart.toString(16)}..0x${item.fn.fnEnd.toString(16)} (size=${item.fn.size}) | check=${st}`
    );
  }
  lines.push('');
  lines.push('--- HEX DUMPS OF TOP RELEVANT FUNCTIONS (capped at 3072 bytes each) ---');
  for (const item of dumpTargets) {
    lines.push('');
    lines.push(`### ${item.fn.name} (fileOff=0x${item.fn.fnStart.toString(16)}, VA=0x${item.fn.fnVA.toString(16)}, size=${item.fn.size})`);
    const dumpLen = Math.min(item.fn.size, 3072);
    lines.push(formatHexDump(buf, item.fn.fnStart, dumpLen));
  }

  fs.writeFileSync(opts.reportPath, lines.join('\n') + '\n', 'utf8');
  console.log(`\n[REPORT] Создан файл диагностики: ${opts.reportPath}`);
  console.log('         Просто прикрепите этот файл в чат — по нему обновим lib/binary-utils.js за пару минут.');
}

main().catch((err) => {
  console.error('[FATAL]', err && err.stack ? err.stack : err);
  process.exit(1);
});
