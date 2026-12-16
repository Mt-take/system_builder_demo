// System Lab: STAGE 04〜15 の世界シミュレーション（engine.js から呼ばれる）
// 機器・配線・アドレス・経路・公開設定・FW・サービス・データ・認証・攻撃・仮想化の状態を持ち、操作の可否と結果を判定する。
// 実ネットワークには一切触れない。アドレスは架空（192.168.x.x と文書用の 203.0.113.0/24）。
function createWorld() {
  'use strict';
  const clone = x => JSON.parse(JSON.stringify(x));
  class Rejected extends Error { constructor(msg, rows) { super(msg); this.rows = rows; } }
  const need = (c, msg, rows) => { if (!c) throw new Rejected(msg, rows); };

  /* ---------- 定数 ---------- */
  const COLS = 10, ROWS = 6;
  // 領域：店内（0〜3列）・サーバー室（4〜6列）・社外（8〜9列）。7列は壁（置けない）
  const ZONES = [
    { id: 'office', name: '店内', area: { col: 0, row: 0, w: 4, h: 6 }, floor: 'floor_office' },
    { id: 'server', name: 'サーバー室', area: { col: 4, row: 0, w: 3, h: 6 }, floor: 'floor_server', from: 5 },
    { id: 'internet', name: 'インターネット（社外）', area: { col: 8, row: 0, w: 2, h: 6 }, floor: 'outside', from: 6 },
  ];
  const RT = { lan: '192.168.1.1', srv: '192.168.2.1', wan: '203.0.113.10' };
  const ISP_DNS = '203.0.113.53';
  const WEB_LATEST = '2.4', WEB_OLD = '1.8';
  // 置ける機器（カタログ）。ports はLANの口の数、res は物理資源
  const ITEMS = {
    pc2: { type: 'pc', name: 'PC-02', asset: 'pc_off', ports: 1, zone: 'office', stage: 4 },
    switch: { type: 'switch', name: 'スイッチ', asset: 'switch', ports: 8, zone: 'office', stage: 4 },
    server: { type: 'server', name: 'サーバー機', asset: 'server', ports: 2, zone: 'server', stage: 5, res: { cpu: 4, ram: 16, disk: 512 } },
    router: { type: 'router', name: 'ルーター', asset: 'router', ports: 3, zone: 'office', stage: 6 },
    switch2: { type: 'switch', name: 'スイッチ（サーバー室）', asset: 'switch', ports: 8, zone: 'server', stage: 13 },
    vmhost: { type: 'host', name: '仮想化ホスト', asset: 'server', ports: 2, zone: 'server', stage: 14, res: { cpu: 16, ram: 64, disk: 2000 } },
  };
  const ITEM_ID = { pc2: 'pc2', switch: 'sw1', server: 'srv', router: 'rt', switch2: 'sw2', vmhost: 'vmh' };
  // サービス（ソフト）。layer は機器の中の層、req は必要な資源
  const SVC = {
    share: { name: 'ファイル共有', layer: 'function', req: { cpu: 0, ram: 1, disk: 1 }, hosts: ['pc', 'server', 'vm'] },
    web: { name: 'Webサーバー', layer: 'middleware', req: { cpu: 1, ram: 2, disk: 2 }, hosts: ['server', 'vm'], stage: 7 },
    dbms: { name: 'DBMS（データベース）', layer: 'middleware', req: { cpu: 1, ram: 4, disk: 20 }, hosts: ['server', 'vm'], stage: 8 },
    orders: { name: '注文アプリ', layer: 'app', req: { cpu: 1, ram: 2, disk: 1 }, hosts: ['server', 'vm'], stage: 9 },
    attendance: { name: '勤怠アプリ', layer: 'app', req: { cpu: 0, ram: 1, disk: 1 }, hosts: ['server', 'vm'], stage: 13 },
    hypervisor: { name: 'ハイパーバイザー', layer: 'hypervisor', req: { cpu: 0, ram: 2, disk: 10 }, hosts: ['host'], stage: 14 },
  };
  const VM_OS = { cpu: 0, ram: 1, disk: 10 }; // 仮想マシンのゲストOS分
  // 通信の種類（サービス）と待ち受けるソフト
  const PROTO = {
    share: { name: 'ファイル共有', svc: 'share' }, http: { name: 'Web（HTTP）', svc: 'web' }, https: { name: 'Web（HTTPS・暗号化）', svc: 'web', tls: true },
    db: { name: 'DB接続', svc: 'dbms' }, admin: { name: '遠隔管理', svc: null }, attendance: { name: '勤怠', svc: 'attendance' }, webout: { name: '社外のWeb', svc: null },
  };

  /* ---------- 基本 ---------- */
  const dev = (w, id) => w.devices[id];
  const zoneOfCell = (c, r) => ZONES.find(z => c >= z.area.col && c < z.area.col + z.area.w && r >= z.area.row && r < z.area.row + z.area.h);
  const isOutside = d => d && (d.type === 'internet' || d.type === 'actor' || d.type === 'remote');
  const subnet = ip => (ip || '').split('.').slice(0, 3).join('.');
  const validIp = ip => /^192\.168\.(1|2)\.(\d{1,3})$/.test(ip || '') && +ip.split('.')[3] >= 2 && +ip.split('.')[3] <= 254;
  const linked = (w, a, b) => w.links.some(l => (l.a === a && l.b === b) || (l.a === b && l.b === a));
  const linksOf = (w, id) => w.links.filter(l => l.a === id || l.b === id);
  const other = (l, id) => (l.a === id ? l.b : l.a);
  const physicalHost = (w, d) => (d.type === 'vm' ? dev(w, d.hostId) : d);
  const powered = (w, d) => !!d && d.power && (d.type !== 'vm' || (dev(w, d.hostId)?.power && dev(w, d.hostId)?.sw.hypervisor?.run));
  const svcHost = (w, svc) => { const all = Object.values(w.devices).filter(d => d.sw && d.sw[svc]); return all.find(d => d.type !== 'pc' && powered(w, d)) || all.find(d => d.type !== 'pc') || all[0]; };
  const rosterHost = w => Object.values(w.devices).find(d => d.type !== 'pc' && d.sw?.share && d.files?.includes('roster')) || dev(w, 'pc1');
  // 同じ「つながり（L2）」に属する機器。ルーターは区切りとして扱い、通過しない
  function segment(w, id) {
    const start = physicalHost(w, dev(w, id))?.id; if (!start) return new Set();
    const seen = new Set([start]), q = [start];
    while (q.length) {
      const cur = q.shift();
      if (dev(w, cur)?.type === 'router' && cur !== start) continue;
      for (const l of linksOf(w, cur)) { const n = other(l, cur); if (!seen.has(n)) { seen.add(n); q.push(n); } }
    }
    for (const d of Object.values(w.devices)) if (d.type === 'vm' && seen.has(d.hostId)) seen.add(d.id);
    return seen;
  }
  // ルーターの各ポートがどの領域につながっているか（つないだ相手のいる領域で決まる）
  function routerPort(w, peerId) {
    const p = dev(w, peerId); if (!p) return null;
    if (p.type === 'internet') return 'wan';
    return p.zone === 'server' ? 'srv' : 'lan';
  }
  function routerIfFor(w, id) { // id の属するつながりにルーターのどのポートがあるか
    const rt = dev(w, 'rt'); if (!rt) return null;
    const seg = segment(w, id);
    for (const l of linksOf(w, 'rt')) { const n = other(l, 'rt'); if (seg.has(n) && n !== 'rt') return routerPort(w, n); }
    return null;
  }
  const zoneOfDevice = (w, d) => (isOutside(d) ? 'internet' : subnet(d.ip) === '192.168.2' ? 'server' : 'office');
  // 物理的な道筋（描画用）：リンクをたどる最短経路
  function physPath(w, from, to) {
    const a = physicalHost(w, dev(w, from))?.id, b = physicalHost(w, dev(w, to))?.id;
    const prev = new Map([[a, null]]), q = [a];
    while (q.length) { const c = q.shift(); if (c === b) break; for (const l of linksOf(w, c)) { const n = other(l, c); if (!prev.has(n)) { prev.set(n, c); q.push(n); } } }
    if (!prev.has(b)) return null;
    const p = []; for (let c = b; c; c = prev.get(c)) p.unshift(c);
    if (to !== b) p.push(to); if (from !== a) p.unshift(from);
    return p;
  }
  const used = (w, d) => { const u = { cpu: 0, ram: 0, disk: 0 }; for (const k of Object.keys(d.sw || {})) for (const r of ['cpu', 'ram', 'disk']) u[r] += SVC[k]?.req[r] || 0; if (d.type === 'vm') for (const r of ['cpu', 'ram', 'disk']) u[r] += VM_OS[r]; return u; };
  const capacity = (w, d) => (d.type === 'vm' ? d.alloc : d.res || { cpu: 2, ram: 8, disk: 128 });
  const vmAlloc = (w, hostId) => { const u = { cpu: 0, ram: 0, disk: 0 }; for (const v of Object.values(w.devices)) if (v.type === 'vm' && v.hostId === hostId) for (const r of ['cpu', 'ram', 'disk']) u[r] += v.alloc[r]; return u; };

  /* ---------- 通信の判定（simulation_rules N01〜N09 の簡略版） ---------- */
  // 結果：{ outcome:'delivered'|'blocked'|'failed', path, events:[{at,kind,ok,msg,code}], blockedAt }
  function reach(w, fromId, toId, proto, opt = {}) {
    const ev = [], P = PROTO[proto];
    const S = dev(w, fromId);
    let D = toId === 'public' ? null : dev(w, toId);
    const out = (outcome, at, msg, code, kind) => { if (msg) ev.push({ at, kind: kind || 'reject', ok: false, msg, code }); return { outcome, path: physPath(w, fromId, (D || S).id) || [fromId], events: ev, blockedAt: at, code }; };
    const ok = (at, kind, msg) => ev.push({ at, kind, ok: true, msg });
    if (!S) return out('failed', fromId, '送信元の機器がありません。', 'N00');
    if (!powered(w, S)) return out('failed', S.id, `${S.name} の電源が入っていません。`, 'N07_power');
    if (!isOutside(S) && !validIp(S.ip)) return out('failed', S.id, `${S.name} にIPアドレスが設定されていません。`, 'N02_no_address');
    ok(S.id, 'send', `${S.name} が「${P.name}」の要求を送る`);
    if (opt.byName) {
      if (!S.dns) return out('failed', S.id, `${S.name} にDNSサーバーが設定されていないので、名前（${opt.byName}）からアドレスを調べられません。`, 'N03_dns');
      const dnsOk = S.dns === RT.lan ? !!dev(w, 'rt') && linked(w, 'rt', 'net') && routerIfFor(w, S.id) === 'lan' : S.dns === ISP_DNS;
      if (!dnsOk) return out('failed', S.id, `DNSサーバー（${S.dns}）に問い合わせできません。`, 'N03_dns');
      ok(S.id, 'resolve', `DNSで ${opt.byName} のアドレスが分かった`);
    }
    const insideS = !isOutside(S);
    // 社外から社内へ：ルーターの公開設定（ポート転送）で宛先が決まる
    if (!insideS && toId === 'public') {
      const rt = dev(w, 'rt');
      if (!rt || !linked(w, 'rt', 'net')) return out('failed', 'net', '店のネットワークがインターネットにつながっていません。', 'N04_no_path');
      const f = w.forwards.find(f => f.proto === proto || f.proto === 'all');
      if (!f) return out('blocked', 'rt', `ルーターに「${P.name}」の公開設定がないので、社外からの要求は社内に入れません。`, 'N05_not_published', 'filter');
      D = dev(w, f.to);
      if (!D) return out('failed', 'rt', '公開設定の転送先の機器がありません。', 'N05_forward_missing');
      ok('rt', 'forward', `ルーターが公開設定に従って ${D.name} へ転送`);
    }
    if (!D) return out('failed', fromId, '宛先がありません。', 'N00');
    const insideD = !isOutside(D);
    // アドレスの重複は経路に関係なく宛先・送信元を定められなくする（N02）。電源の入っている機器どうしで判定
    for (const X of [S, D]) {
      if (isOutside(X) || !X.ip) continue;
      const dup = Object.values(w.devices).filter(o => o.id !== X.id && o.ip === X.ip && powered(w, o));
      if (dup.length) return out('failed', X.id, `${[X, ...dup].map(o => o.name).join(' と ')} が同じIPアドレス（${X.ip}）なので、宛先が定まりません。`, 'N02_ip_conflict');
    }
    // 経路
    if (insideS && insideD) {
      const sameSeg = segment(w, S.id).has(D.id);
      if (sameSeg) {
        if (!validIp(D.ip)) return out('failed', D.id, `${D.name} にIPアドレスが設定されていません。`, 'N02_no_address');
        if (subnet(S.ip) !== subnet(D.ip)) return out('failed', S.id, `${S.name}（${S.ip}）と ${D.name}（${D.ip}）はネットワーク部が違うので、同じつながりの中でも直接は届きません。`, 'N02_subnet');
      } else {
        const ifS = routerIfFor(w, S.id), ifD = routerIfFor(w, D.id);
        if (!ifS || !ifD) return out('failed', S.id, `${S.name} から ${D.name} までケーブルの道がありません。`, 'N04_no_path');
        if (subnet(S.ip) !== subnet(RT[ifS])) return out('failed', S.id, `${S.name} のアドレス（${S.ip}）が、つながっているネットワーク（${subnet(RT[ifS])}.x）と合っていないので、ルーターに届きません。`, 'N02_subnet');
        if (S.gw !== RT[ifS]) return out('failed', S.id, `${S.name} のデフォルトゲートウェイが ${RT[ifS]}（ルーター）になっていないので、別のネットワークへ送れません。`, 'N04_gateway');
        if (!validIp(D.ip)) return out('failed', D.id, `${D.name} にIPアドレスが設定されていません。`, 'N02_no_address');
        if (subnet(D.ip) !== subnet(RT[ifD])) return out('failed', D.id, `${D.name} のアドレスが、つながっているネットワーク（${subnet(RT[ifD])}.x）と合っていません。`, 'N02_subnet');
        if (D.gw !== RT[ifD]) return out('failed', D.id, `${D.name} のデフォルトゲートウェイが設定されていないので、返事を返せません。`, 'N04_gateway');
        ok('rt', 'forward', 'ルーターが別のネットワークへ転送');
        const f = firewall(w, zoneOfDevice(w, S), zoneOfDevice(w, D), proto); if (f) return out('blocked', 'rt', f, 'N05_filter_denied', 'filter');
      }
    } else if (insideS && !insideD) {
      const ifS = routerIfFor(w, S.id);
      if (!ifS || !linked(w, 'rt', 'net')) return out('failed', S.id, `${S.name} からインターネットまでの道がありません（ルーターと回線の接続）。`, 'N04_no_path');
      if (subnet(S.ip) !== subnet(RT[ifS])) return out('failed', S.id, `${S.name} のアドレス（${S.ip}）が、つながっているネットワーク（${subnet(RT[ifS])}.x）と合っていないので、ルーターに届きません。`, 'N02_subnet');
      if (S.gw !== RT[ifS]) return out('failed', S.id, `${S.name} のデフォルトゲートウェイが ${RT[ifS]}（ルーター）になっていないので、社外へ送れません。`, 'N04_gateway');
      ok('rt', 'forward', 'ルーターがインターネットへ送り出す');
      const f = firewall(w, zoneOfDevice(w, S), 'internet', proto); if (f) return out('blocked', 'rt', f, 'N05_filter_denied', 'filter');
    } else if (!insideS && insideD) {
      if (!validIp(D.ip)) return out('failed', D.id, `${D.name} にIPアドレスが設定されていません。`, 'N02_no_address');
      const ifD = routerIfFor(w, D.id);
      if (!ifD || ifD === 'wan') return out('failed', 'rt', `ルーターから ${D.name} までケーブルの道がありません。`, 'N04_no_path');
      if (subnet(D.ip) !== subnet(RT[ifD])) return out('failed', D.id, `${D.name} のアドレス（${D.ip}）が、つながっているネットワーク（${subnet(RT[ifD])}.x）と合っていないので、ルーターから届きません。`, 'N02_subnet');
      if (D.gw !== RT[ifD]) return out('failed', D.id, `${D.name} のデフォルトゲートウェイが ${RT[ifD]}（ルーター）になっていないので、社外へ返事を返せません。`, 'N04_gateway');
      const f = firewall(w, 'internet', zoneOfDevice(w, D), proto); if (f) return out('blocked', 'rt', f, 'N05_filter_denied', 'filter');
    }
    // 宛先の待ち受け
    if (!powered(w, D)) return out('failed', D.id, `${D.name} の電源が入っていない（または動いていない）ので応答がありません。`, 'N07_power');
    if (P.svc) {
      const sw = D.sw?.[P.svc];
      if (!sw) return out('failed', D.id, `${D.name} に${SVC[P.svc].name}が入っていません。`, 'N06_no_listener');
      if (!sw.run) return out('failed', D.id, `${D.name} の${SVC[P.svc].name}が停止しています。`, 'N06_no_listener');
      if (P.tls && !w.cfg.tls) return out('failed', D.id, `${D.name} のWebサーバーは暗号化（HTTPS）の設定がされていません。`, 'N06_no_tls');
    }
    if (proto === 'admin' && !(D.type === 'server' || D.type === 'vm')) return out('failed', D.id, `${D.name} は遠隔管理を受け付けていません。`, 'N06_no_listener');
    ok(D.id, 'deliver', `${D.name} が受け取った`);
    return { outcome: 'delivered', path: physPath(w, fromId, D.id) || [fromId, D.id], events: ev, target: D.id };
  }
  // ルーターのファイアウォール。上から順に最初に一致したルール。一致しなければ既定の動作
  function firewall(w, fromZone, toZone, proto) {
    const fw = w.fw; if (!fw.on) return null;
    const m = (p, v) => p === 'any' || p === v;
    const r = fw.rules.find(r => m(r.from, fromZone) && m(r.to, toZone) && m(r.proto, proto));
    const act = r ? r.act : fw.def;
    if (act === 'allow') return null;
    return `ファイアウォールが遮断（${r ? `ルール ${fw.rules.indexOf(r) + 1}` : 'どれにも当たらない通信は遮断'}）`;
  }

  /* ---------- 利用者の操作（テスト）と模擬攻撃 ---------- */
  const custName = (w, k) => w.db.customers?.[k === 'A' ? 0 : 1]?.name || (k === 'A' ? '顧客A' : '顧客B');
  const webProto = w => (w.cfg.tls ? 'https' : 'http');
  // 注文アプリまで届いたあとの処理（アプリ→DB）
  function appChain(w, r, label) {
    const ev = r.events, web = dev(w, r.target), ordersHost = svcHost(w, 'orders'), dbHost = svcHost(w, 'dbms');
    const fail = (at, msg, code) => { ev.push({ at, kind: 'reject', ok: false, msg, code }); return { ...r, outcome: 'failed', blockedAt: at, code }; };
    if (!ordersHost || !ordersHost.sw.orders.run) return fail(web.id, '注文アプリが動いていません。', 'S06_app_missing');
    if (ordersHost.id !== web.id) { const r2 = reach(w, web.id, ordersHost.id, 'http'); if (r2.outcome !== 'delivered') return fail(r2.blockedAt, `Webサーバーから注文アプリへ届きません：${r2.events.slice(-1)[0]?.msg}`, r2.code); }
    ev.push({ at: ordersHost.id, kind: 'process', ok: true, msg: `注文アプリが${label}を処理` });
    if (!w.appLinks.some(l => l.from === 'orders' && l.to === 'dbms')) return fail(ordersHost.id, '注文アプリとDBMSの連携が設定されていません。', 'S06_link_missing');
    if (!dbHost) return fail(ordersHost.id, 'DBMSが入っていません。', 'S06_db_missing');
    if (dbHost.id !== ordersHost.id) { const r3 = reach(w, ordersHost.id, dbHost.id, 'db'); if (r3.outcome !== 'delivered') return fail(r3.blockedAt, `注文アプリからDBへ届きません：${r3.events.slice(-1)[0]?.msg}`, r3.code); }
    else if (!dbHost.sw.dbms.run) return fail(dbHost.id, 'DBMSが停止しています。', 'N06_no_listener');
    if (!w.db.created) return fail(dbHost.id, 'DBに表（テーブル）がありません。', 'S07_no_table');
    ev.push({ at: dbHost.id, kind: 'store', ok: true, msg: `DB（${dbHost.name}）に記録` });
    return { ...r, path: [...r.path, ...(ordersHost.id !== web.id ? [ordersHost.id] : []), ...(dbHost.id !== ordersHost.id ? [dbHost.id] : [])], target: dbHost.id };
  }
  const TESTS = {
    share_pc2_pc1: { label: 'PC-02 から PC-01 の名簿を開く', run: w => reach(w, 'pc2', 'pc1', 'share') },
    share_pc1_srv: { label: 'PC-01 からサーバーの名簿を開く', run: w => reach(w, 'pc1', rosterHost(w).id, 'share') },
    share_pc2_srv: { label: 'PC-02 からサーバーの名簿を開く', run: w => reach(w, 'pc2', rosterHost(w).id, 'share') },
    web_out: { label: 'PC-01 から取引先のサイト（partner.example）を見る', run: w => reach(w, 'pc1', 'partner', 'webout', { byName: 'partner.example' }) },
    probe_in: { label: '社外から店のPCのファイル共有をのぞく（模擬）', expect: 'blocked', run: w => reach(w, 'atk', 'public', 'share') },
    site: { label: 'お客さんが店のホームページを見る', run: w => reach(w, 'cust', 'public', webProto(w)) },
    probe_share: { label: '社外からサーバーのファイル共有をのぞく（模擬）', expect: 'blocked', run: w => reach(w, 'atk', 'public', 'share') },
    order: { label: `お客さんがWebで注文する`, run: w => { const r = reach(w, 'cust', 'public', webProto(w)); if (r.outcome !== 'delivered') return r; const r2 = appChain(w, r, '注文'); if (r2.outcome === 'delivered' && !w.cfg.tls && w.stage >= 11) r2.note = '暗号化されていない通信'; return r2; } },
    myorders: { label: `お客さんが自分の注文履歴を見る`, run: w => { const r = reach(w, 'cust', 'public', webProto(w)); if (r.outcome !== 'delivered') return r; const r2 = appChain(w, r, '履歴の表示'); if (r2.outcome !== 'delivered') return r2; if (w.cfg.login) r2.events.push({ at: svcHost(w, 'orders').id, kind: 'auth', ok: true, msg: '本人確認（ログイン）に成功' }); if (!(w.db.orders || []).some(o => o.owner === 'A')) { r2.events.push({ at: r2.target, kind: 'read', ok: false, msg: 'まだ注文がありません。先に注文しましょう。' }); return { ...r2, outcome: 'failed', blockedAt: r2.target, code: 'S07_no_record' }; } r2.events.push({ at: r2.target, kind: 'read', ok: true, msg: '自分の注文が表示された' }); return r2; } },
    attendance: { label: '従業員（PC-02）が勤怠アプリで出勤を記録する', run: w => { const h = svcHost(w, 'attendance'); if (!h) return { outcome: 'failed', path: ['pc2'], events: [{ at: 'pc2', kind: 'reject', ok: false, msg: '勤怠アプリがどこにも入っていません。', code: 'N06_no_listener' }], blockedAt: 'pc2' }; return reach(w, 'pc2', h.id, 'attendance'); } },
  };
  // 模擬攻撃（security_scenarios T01〜T08）。状態から被害の有無を判定する。実際の攻撃手順は扱わない
  const ATTACKS = {
    T01: { label: '不正アクセス', what: '社外からDBへ直接つなぎ、名簿を読み出そうとする', run: w => { const r = reach(w, 'atk', 'public', 'db'); return r.outcome === 'delivered' ? hit(r, 'data_leak', `DBへ社外から直接つながり、顧客${(w.db.customers || []).length}件が読み出された`) : stop(r); } },
    T02: { label: '盗聴・改ざん', what: 'お客さんとWebの間の通信を途中で読み取り、書き換えようとする', run: w => { const r = reach(w, 'cust', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, 'お客さんの通信自体が届いていない'); return w.cfg.tls ? stop({ ...r, events: [...r.events, { at: 'net', kind: 'filter', ok: false, msg: '通信が暗号化（HTTPS）されているため、途中で読めず、書き換えも検知される' }] }) : hit(r, 'data_tamper', '暗号化されていない通信（HTTP）が途中で読まれ、注文内容が書き換えられた', 'net'); } },
    T03: { label: 'なりすまし', what: `他人が${'顧客A'}になりすまして注文履歴を見ようとする`, run: w => { const r = reach(w, 'atk', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, '店のサイトに届かない'); const h = svcHost(w, 'orders'); if (!h) return na(r, '注文アプリがない'); if (!w.cfg.login) return hit(r, 'data_leak', `ログインがないので、だれでも${custName(w, 'A')}として注文履歴を開けた`, h.id); if (!w.cfg.strong && !w.cfg.mfa) return hit(r, 'data_leak', `よく使われるパスワードを順に試され、${custName(w, 'A')}のアカウントに入られた`, h.id); return stop({ ...r, events: [...r.events, { at: h.id, kind: 'auth', ok: false, msg: w.cfg.mfa ? '2段階の確認（多要素認証）で本人でないと分かり拒否' : '推測されにくいパスワードの決まりで、試行が通らない' }], blockedAt: h.id }); } },
    T04: { label: '権限逸脱', what: `${'顧客A'}が、注文番号を変えて他人（顧客B）の注文を見ようとする`, run: w => { const r = reach(w, 'cust', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, '店のサイトに届かない'); const h = svcHost(w, 'orders'); if (!h) return na(r, '注文アプリがない'); if (!w.cfg.authz) return hit(r, 'data_leak', `${custName(w, 'A')}に${custName(w, 'B')}の注文（住所・品物）が見えてしまった`, h.id); return stop({ ...r, events: [...r.events, { at: h.id, kind: 'authorize', ok: false, msg: '注文の持ち主ではないので表示を拒否（認可）' }], blockedAt: h.id }); } },
    T05: { label: 'アプリへの攻撃', what: '注文フォームに細工した文字を入れ、DBの全件を引き出そうとする', run: w => { const r = reach(w, 'atk', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, '店のサイトに届かない'); const h = svcHost(w, 'orders'); if (!h) return na(r, '注文アプリがない'); if (w.cfg.waf) return stop({ ...r, events: [...r.events, { at: 'rt', kind: 'filter', ok: false, msg: 'WAFが不審な入力を遮断' }], blockedAt: 'rt' }); if (w.cfg.safeInput) return stop({ ...r, events: [...r.events, { at: h.id, kind: 'process', ok: false, msg: '注文アプリが入力を文字として扱い（入力チェック）、命令として実行しない' }], blockedAt: h.id }); return hit(r, 'data_leak', `入力が命令として実行され、顧客${(w.db.customers || []).length}件が引き出された`, h.id); } },
    T06: { label: '機器の乗っ取り', what: '古いWebサーバーの既知の弱点を突き、機器を操作しようとする', run: w => { const r = reach(w, 'atk', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, '店のサイトに届かない'); const h = dev(w, r.target); const v = h.sw.web.ver; if (v !== WEB_LATEST) return hit(r, 'device_compromised', `Webサーバー（バージョン${v}）の既知の弱点を突かれ、${h.name}が乗っ取られた`, h.id); return stop({ ...r, events: [...r.events, { at: h.id, kind: 'process', ok: false, msg: `Webサーバーは更新済み（${v}）で、弱点が修正されている` }], blockedAt: h.id }); } },
    T07: { label: '侵害の拡大', what: '乗っ取られたPC-02から、サーバーへ遠隔管理で入り込もうとする', run: w => { const t = svcHost(w, 'dbms') || dev(w, 'srv'); if (!t) return na({ path: ['pc2'], events: [] }, 'サーバーがない'); const r = reach(w, 'pc2', t.id, 'admin'); if (r.outcome !== 'delivered') return stop(r); if (!w.cfg.pc2Admin) return stop({ ...r, events: [...r.events, { at: t.id, kind: 'authorize', ok: false, msg: 'PC-02の利用者は一般権限で、サーバーの管理はできない（最小権限）' }], blockedAt: t.id }); return hit(r, 'device_compromised', `PC-02の管理者権限でサーバー（${t.name}）に入り込まれ、被害が広がった`, t.id); } },
    T08: { label: 'サービス妨害', what: '大量の要求を送りつけ、店のサイトを使えなくしようとする', run: w => { const r = reach(w, 'atk', 'public', webProto(w)); if (r.outcome !== 'delivered') return na(r, '店のサイトに届かない'); const flood = w.cfg.rateLimit ? 40 : 250; const webs = Object.values(w.devices).filter(d => d.sw?.web?.run && powered(w, d) && (d.id === r.target || reach(w, d.id, 'partner', 'webout').outcome === 'delivered')).length; const cap = (w.cfg.lb && webs >= 2 ? webs : 1) * 150; const ev = [...r.events, ...(w.cfg.rateLimit ? [{ at: 'rt', kind: 'filter', ok: true, msg: 'ルーターが同じ相手からの大量の要求を制限（流量制限）' }] : []), ...(w.cfg.lb && webs >= 2 ? [{ at: 'rt', kind: 'forward', ok: true, msg: `負荷分散で${webs}台のWebサーバーに振り分け` }] : [])]; if (flood + 30 > cap) return hit({ ...r, events: ev }, 'service_overload', `毎秒${flood}件の要求で処理能力（${cap}件）を超え、正規のお客さんもつながらなくなった`, r.target); return stop({ ...r, events: [...ev, { at: r.target, kind: 'process', ok: true, msg: `要求は${flood}件に抑えられ、処理能力（${cap}件）の内で正規の利用も続く` }], blockedAt: r.target }); } },
  };
  function hit(r, effect, msg, at) { return { status: 'impact', effect, outcome: 'delivered', path: r.path, events: [...r.events, { at: at || r.target, kind: 'compromise', ok: false, msg, code: 'IMPACT' }], at: at || r.target, summary: msg }; }
  function stop(r) { const last = [...r.events].reverse().find(e => !e.ok); return { status: 'blocked', outcome: 'blocked', path: r.path, events: r.events, at: r.blockedAt, summary: last ? `防げた：${last.msg}` : '防げた' }; }
  function na(r, why) { return { status: 'not_applicable', outcome: 'failed', path: r.path || [], events: r.events || [], summary: `試せない：${why}` }; }

  /* ---------- ステージ（クリア条件はすべてこの状態から判定する） ---------- */
  const fresh = (w, id) => { const r = w.results[id]; return r && r.rev === w.rev ? r : null; };
  const passed = (w, id) => { const r = fresh(w, id); return !!r && (TESTS[id].expect === 'blocked' ? r.outcome === 'blocked' : r.outcome === 'delivered'); };
  const atkFresh = (w, id) => { const r = w.attacks[id]; return r && r.rev === w.rev ? r : null; };
  const blocked = (w, id) => atkFresh(w, id)?.status === 'blocked';
  const seen = (w, id) => !!w.attacks[id]?.impactSeen;
  const has = (w, id) => !!dev(w, id);
  const lanOk = (w, id) => validIp(dev(w, id)?.ip);
  const run = (w, svc) => { const h = svcHost(w, svc); return !!h && h.sw[svc].run && powered(w, h); };
  const CHECKS = {
    4: [
      ['place_pc2', w => has(w, 'pc2')], ['place_switch', w => has(w, 'sw1')],
      ['cable', w => linked(w, 'pc1', 'sw1') && linked(w, 'pc2', 'sw1')],
      ['ip', w => lanOk(w, 'pc1') && lanOk(w, 'pc2') && subnet(dev(w, 'pc1').ip) === subnet(dev(w, 'pc2').ip) && dev(w, 'pc1').ip !== dev(w, 'pc2').ip],
      ['share', w => !!dev(w, 'pc1').sw.share?.run],
      ['test', w => passed(w, 'share_pc2_pc1')]],
    5: [
      ['place_server', w => has(w, 'srv') && segment(w, 'srv').has('sw1')],
      ['ip', w => lanOk(w, 'srv') && subnet(dev(w, 'srv').ip) === subnet(dev(w, 'pc1').ip) && !Object.values(w.devices).some(d => d.id !== 'srv' && d.ip === dev(w, 'srv').ip)],
      ['share', w => !!dev(w, 'srv').sw.share && dev(w, 'srv').files.includes('roster')],
      ['down', w => !!w.obs.serverDown],
      ['test', w => passed(w, 'share_pc1_srv') && passed(w, 'share_pc2_srv')]],
    6: [
      ['place_router', w => has(w, 'rt') && linked(w, 'rt', 'net') && segment(w, 'rt').has('sw1')],
      ['gateway', w => dev(w, 'pc1').gw === RT.lan],
      ['dns', w => !!dev(w, 'pc1').dns],
      ['out', w => passed(w, 'web_out')],
      ['in', w => passed(w, 'probe_in')]],
    7: [
      ['web', w => !!dev(w, 'srv')?.sw.web?.run],
      ['gateway', w => dev(w, 'srv')?.gw === RT.lan],
      ['publish', w => w.forwards.some(f => f.proto === 'http' || f.proto === 'all')],
      ['site', w => passed(w, 'site')],
      ['probe', w => passed(w, 'probe_share')]],
    8: [
      ['dbms', w => run(w, 'dbms')],
      ['import', w => !!w.db.created && w.db.customers.length > 0],
      ['update', w => updatedOne(w)],
      ['persist', w => !!w.obs.dbPersist]],
    9: [
      ['app', w => run(w, 'orders')],
      ['link', w => w.appLinks.some(l => l.from === 'orders' && l.to === 'dbms')],
      ['order', w => passed(w, 'order') && (w.db.orders || []).some(o => o.owner === 'A')]],
    10: [
      ['seen', w => seen(w, 'T03') && seen(w, 'T04')],
      ['login', w => w.cfg.login], ['authz', w => w.cfg.authz],
      ['after', w => blocked(w, 'T03') && blocked(w, 'T04')],
      ['legit', w => passed(w, 'myorders')]],
    11: [
      ['seen', w => seen(w, 'T01') && seen(w, 'T02')],
      ['tls', w => w.cfg.tls && w.forwards.some(f => f.proto === 'https' || f.proto === 'all')],
      ['after', w => blocked(w, 'T01') && blocked(w, 'T02')],
      ['legit', w => passed(w, 'order')]],
    12: [
      ['seen', w => seen(w, 'T05') && seen(w, 'T06')],
      ['after', w => blocked(w, 'T05') && blocked(w, 'T06')],
      ['legit', w => passed(w, 'order')]],
    13: [
      ['seen', w => seen(w, 'T07')],
      ['attendance', w => run(w, 'attendance')],
      ['after', w => blocked(w, 'T07')],
      ['legit', w => passed(w, 'attendance') && passed(w, 'share_pc2_srv')]],
    14: [
      ['host', w => has(w, 'vmh') && dev(w, 'vmh').power && linksOf(w, 'vmh').length > 0],
      ['hypervisor', w => !!dev(w, 'vmh')?.sw.hypervisor?.run],
      ['vms', w => { const a = svcHost(w, 'web'), b = svcHost(w, 'dbms'); return a?.type === 'vm' && b?.type === 'vm' && a.id !== b.id; }],
      ['retire', w => !!dev(w, 'srv') && !dev(w, 'srv').power && !Object.keys(dev(w, 'srv').sw).length],
      ['legit', w => passed(w, 'order') && passed(w, 'share_pc2_srv') && passed(w, 'attendance')]],
    15: [
      ['seen', w => seen(w, 'T08')],
      ['audit', w => !!w.audit && w.audit.rev === w.rev && w.audit.ok]],
  };
  function updatedOne(w) { const b = w.db.baseline || []; const c = w.db.customers || []; if (!c.length || b.length !== c.length) return false; const diff = c.filter((r, i) => r.visits !== b[i].visits); return diff.length === 1; }
  const AUDIT = { tests: ['order', 'myorders', 'share_pc2_srv', 'attendance', 'web_out', 'probe_share'], attacks: ['T01', 'T02', 'T03', 'T04', 'T05', 'T06', 'T07', 'T08'] };

  /* ---------- 状態 ---------- */
  function init(pcState) {
    // 店主がPC-01でつけている顧客名簿（架空）。旧ステージ03で来店行を保存したセーブは、その行を使う
    const saved = pcState.files.map(f => f.content || '').join('\n').split('\n').map(x => x.trim()).filter(x => x.startsWith('来店：'));
    const roster = (saved.length ? saved : ['来店：佐藤さん（はじめて）', '来店：鈴木さん（2回目）', '来店：高橋さん（予約あり）']).join('\n');
    const w = {
      v: 1, stage: 4, rev: 0,
      devices: {
        pc1: { id: 'pc1', type: 'pc', name: 'PC-01', asset: 'pc_off', cell: [1, 2], zone: 'office', power: true, ip: null, gw: null, dns: null, sw: {}, files: ['roster'], ports: 1, res: { cpu: 2, ram: 8, disk: 128 }, from: 'S01-03' },
      },
      links: [], forwards: [], fw: { on: false, def: 'allow', rules: [] }, appLinks: [],
      cfg: { tls: false, login: false, strong: false, mfa: false, authz: false, safeInput: false, waf: false, rateLimit: false, lb: false, pc2Admin: true },
      roster: roster.split('\n').map(s => s.trim()).filter(Boolean),
      db: { created: false, customers: [], orders: [], baseline: null, undo: null },
      results: {}, attacks: {}, obs: {}, audit: null, log: [], serial: 0,
    };
    return w;
  }
  // ステージ開始時に世界へ加わるもの（社外の人・既存の設定など）
  function enter(w, n) {
    w.stage = n;
    if (n >= 6 && !dev(w, 'net')) {
      w.devices.net = { id: 'net', type: 'internet', name: 'インターネット', asset: 'internet', cell: [8, 2], zone: 'internet', power: true, sw: {}, ports: 9 };
      w.devices.partner = { id: 'partner', type: 'remote', name: '取引先のサイト（partner.example）', asset: 'internet', cell: [9, 1], zone: 'internet', power: true, sw: {}, hidden: true };
      w.devices.atk = { id: 'atk', type: 'actor', name: '模擬攻撃者', asset: 'attacker_actor', cell: [9, 4], zone: 'internet', power: true, sw: {}, actor: 'attacker' };
    }
    if (n >= 7 && !dev(w, 'cust')) w.devices.cust = { id: 'cust', type: 'actor', name: 'お客さん', asset: 'customer_actor', cell: [9, 0], zone: 'internet', power: true, sw: {}, actor: 'customer' };
    if (n === 10 && !(w.db.orders || []).some(o => o.owner === 'B')) w.db.orders.push({ id: 'o' + (++w.serial), owner: 'B', item: 'ギフトセット', note: `${custName(w, 'B')}の既存の注文（住所つき）` });
    if (n === 11 && !w.forwards.some(f => f.proto === 'db')) { const h = svcHost(w, 'dbms'); if (h) w.forwards.push({ proto: 'db', to: h.id, note: '保守業者が以前追加した設定' }); }
    if (n === 13) { const p = dev(w, 'pc2'); if (p) p.effects = ['malware']; }
    w.rev++;
  }
  // 操作の後、結果を古いものとして扱う（設定を変えたら試し直す）
  const touch = w => { w.rev++; w.audit = null; };
  const unlocked = (w, item) => ITEMS[item] && ITEMS[item].stage <= w.stage;
  function cellFree(w, c, r, except) { return !Object.values(w.devices).some(d => d.id !== except && d.type !== 'vm' && !d.hidden && d.cell[0] === c && d.cell[1] === r); }

  /* ---------- 操作 ---------- */
  function apply(w, a, pcState) {
    const d = a.id ? dev(w, a.id) : null;
    switch (a.op) {
      case 'place': {
        const it = ITEMS[a.item]; need(it && unlocked(w, a.item), 'この機器はまだ使えません。');
        const id = ITEM_ID[a.item]; need(!dev(w, id), `${it.name}はすでに置いてあります。`);
        const z = zoneOfCell(a.cell?.[0], a.cell?.[1]); need(z && cellFree(w, a.cell[0], a.cell[1]), '空いている床を選びましょう。');
        need(z.id === it.zone || (it.zone === 'office' && z.id === 'server' && it.type !== 'switch'), z.id === 'internet' ? '社外（インターネット側）には店の機器を置けません。' : `${it.name}は${ZONES.find(x => x.id === it.zone).name}に置きましょう。`);
        need(!z.from || z.from <= w.stage, 'この場所はまだ使えません。');
        w.devices[id] = { id, type: it.type, name: it.name, asset: it.asset, cell: a.cell, zone: z.id, power: true, ip: null, gw: null, dns: null, sw: {}, files: [], ports: it.ports, res: it.res ? clone(it.res) : undefined };
        if (id === 'pc2') w.devices[id].res = { cpu: 2, ram: 8, disk: 128 };
        break;
      }
      case 'move': {
        need(d && !isOutside(d) && d.type !== 'vm', '動かせる機器を選びましょう。');
        const z = zoneOfCell(a.cell?.[0], a.cell?.[1]); need(z && z.id !== 'internet' && cellFree(w, a.cell[0], a.cell[1], d.id) && (!z.from || z.from <= w.stage), '空いている床を選びましょう。');
        d.cell = a.cell; d.zone = z.id; break;
      }
      case 'cable': {
        const A = dev(w, a.a), B = dev(w, a.b); need(A && B && A.id !== B.id, 'つなぐ2台を選びましょう。');
        need(!(A.type === 'actor' || B.type === 'actor' || A.type === 'remote' || B.type === 'remote' || A.type === 'vm' || B.type === 'vm'), 'この相手にはケーブルをつなげません。');
        need(!linked(w, A.id, B.id), 'すでにつながっています。');
        if (A.type === 'internet' || B.type === 'internet') need(A.type === 'router' || B.type === 'router', 'インターネットの回線はルーターにつなぎます。');
        for (const X of [A, B]) {
          const free = X.ports - linksOf(w, X.id).length;
          need(free > 0, `${X.name}の空きポートがありません（${X.ports}口すべて使用中）。`, [{ label: `${X.name}の空きポート`, need: '1以上', actual: String(free), ok: false }]);
          if (X.type === 'router') { const port = routerPort(w, X === A ? B.id : A.id); need(!linksOf(w, 'rt').some(l => routerPort(w, other(l, 'rt')) === port), `ルーターの${port === 'wan' ? 'WAN（回線）' : port === 'srv' ? 'サーバー室側' : '店内側'}ポートはすでに使っています。`); need(port !== 'srv' || w.stage >= 13, 'ルーターのサーバー室側ポートは、ステージ13から使えます。'); }
        }
        need(!(A.type === 'pc' && B.type === 'pc'), 'PC同士はスイッチを介してつなぎましょう（このゲームでは直結は扱いません）。');
        w.links.push({ a: A.id, b: B.id }); break;
      }
      case 'uncable': need(linked(w, a.a, a.b), 'その2台はつながっていません。'); w.links = w.links.filter(l => !((l.a === a.a && l.b === a.b) || (l.a === a.b && l.b === a.a))); break;
      case 'net': {
        need(d && !isOutside(d) && ['pc', 'server', 'vm', 'host'].includes(d.type), 'アドレスを設定できる機器を選びましょう。');
        if (a.ip !== undefined) { need(a.ip === null || validIp(a.ip), 'IPアドレスは 192.168.1.2〜254 か 192.168.2.2〜254 から選びましょう。'); need(!a.ip || !Object.values(RT).includes(a.ip), 'そのアドレスはルーターが使っています。'); d.ip = a.ip; }
        if (a.gw !== undefined) { need(a.gw === null || [RT.lan, RT.srv].includes(a.gw), 'ゲートウェイはルーターのアドレスを選びましょう。'); d.gw = a.gw; }
        if (a.dns !== undefined) { need(a.dns === null || [RT.lan, ISP_DNS].includes(a.dns), 'DNSサーバーの候補から選びましょう。'); d.dns = a.dns; }
        break;
      }
      case 'power': {
        need(d && ['pc', 'server', 'host', 'vm'].includes(d.type), '電源を操作できる機器を選びましょう。'); need(d.id !== 'pc1' || a.on, 'PC-01は店の仕事で使うので、ここでは切りません。');
        d.power = !!a.on; break;
      }
      case 'install': {
        const S = SVC[a.svc]; need(d && S && (!S.stage || S.stage <= w.stage), 'このソフトはまだ使えません。');
        need(S.hosts.includes(d.type), `${S.name}は${d.name}には入れられません。`);
        need(!d.sw[a.svc], `${S.name}はすでに入っています。`);
        need(!(a.svc === 'share' && d.type === 'pc' && d.id !== 'pc1'), 'ファイル共有は名簿のある機器に入れましょう。');
        need(!svcHost(w, a.svc) || a.svc === 'web' || a.svc === 'share', `${S.name}は${svcHost(w, a.svc)?.name}に入っています。移すときは「移す」を使いましょう。`);
        if (d.type === 'vm') need(powered(w, d), '仮想マシンが動いていません。');
        const cap = capacity(w, d), u = used(w, d), rows = ['cpu', 'ram', 'disk'].map(k => ({ label: k === 'cpu' ? 'CPUコア' : k === 'ram' ? 'メモリ(GB)' : '保存容量(GB)', need: String(u[k] + S.req[k]), actual: String(cap[k]), ok: u[k] + S.req[k] <= cap[k] }));
        need(rows.every(r => r.ok), `${d.name}の資源が足りません。`, rows);
        d.sw[a.svc] = { run: true, ...(a.svc === 'web' ? { ver: w.stage >= 12 && w.webVer ? w.webVer : WEB_OLD } : {}) };
        break;
      }
      case 'uninstall': need(d?.sw[a.svc], 'そのソフトは入っていません。'); need(a.svc !== 'hypervisor' || !Object.values(w.devices).some(v => v.hostId === d.id), '仮想マシンがあるうちは外せません。'); delete d.sw[a.svc]; w.appLinks = w.appLinks.filter(l => svcHost(w, l.from) && svcHost(w, l.to)); break;
      case 'run': need(d?.sw[a.svc], 'そのソフトは入っていません。'); {
        const was = d.sw[a.svc].run; d.sw[a.svc].run = !!a.on;
        if (a.svc === 'dbms' && !was && a.on && w.db.created && w.obs.dbStopped && w.db.customers.length === w.obs.dbStopped) w.obs.dbPersist = true;
        if (a.svc === 'dbms' && was && !a.on && w.db.created) w.obs.dbStopped = w.db.customers.length;
      } break;
      case 'copyRoster': { need(d && d.sw.share, `${d?.name || '移す先'}にファイル共有を入れてから置きましょう。`); need(!d.files.includes('roster'), 'すでに名簿があります。'); const src = rosterHost(w); d.files.push('roster'); if (src.id !== d.id && src.id !== 'pc1') src.files = src.files.filter(f => f !== 'roster'); break; }
      case 'migrate': {
        const S = SVC[a.svc], from = a.from ? dev(w, a.from) : a.svc === 'share' ? Object.values(w.devices).find(x => x.type !== 'pc' && x.sw?.share) : svcHost(w, a.svc), to = dev(w, a.to);
        need(!from || from.sw[a.svc], '移す元にそのソフトがありません。'); need(S && from && to && to.type === 'vm' && from.id !== to.id, '移す先の仮想マシンを選びましょう。');
        need(powered(w, to), '仮想マシンが動いていません。');
        const cap = capacity(w, to), u = used(w, to), rows = ['cpu', 'ram', 'disk'].map(k => ({ label: k === 'cpu' ? 'CPUコア' : k === 'ram' ? 'メモリ(GB)' : '保存容量(GB)', need: String(u[k] + S.req[k]), actual: String(cap[k]), ok: u[k] + S.req[k] <= cap[k] }));
        need(rows.every(r => r.ok), `${to.name}に割り当てた資源が足りません。`, rows);
        to.sw[a.svc] = from.sw[a.svc]; delete from.sw[a.svc];
        if (a.svc === 'share' && from.files.includes('roster')) { from.files = from.files.filter(f => f !== 'roster'); to.files.push('roster'); }
        for (const f of w.forwards) if (f.to === from.id && (a.svc === 'web')) f.stale = true;
        break;
      }
      case 'forward': {
        need(PROTO[a.proto] || a.proto === 'all', '公開する通信を選びましょう。'); need(dev(w, 'rt'), 'ルーターがありません。'); need(w.stage >= 7 || a.remove, '公開設定はステージ07から使えます。');
        w.forwards = w.forwards.filter(f => f.proto !== a.proto);
        if (!a.remove) { need(dev(w, a.to) && !isOutside(dev(w, a.to)), '転送先の機器を選びましょう。'); w.forwards.push({ proto: a.proto, to: a.to }); }
        break;
      }
      case 'fw': {
        need(w.stage >= 11, 'ファイアウォールはステージ11から使えます。');
        const zs = ['any', 'office', 'server', 'internet'], ps = ['any', ...Object.keys(PROTO)];
        need(Array.isArray(a.rules) && a.rules.length <= 12 && a.rules.every(r => zs.includes(r.from) && zs.includes(r.to) && ps.includes(r.proto) && ['allow', 'deny'].includes(r.act)) && ['allow', 'deny'].includes(a.def), 'ルールの形式が正しくありません。');
        w.fw = { on: !!a.on, def: a.def, rules: a.rules.map(r => ({ from: r.from, to: r.to, proto: r.proto, act: r.act })) };
        break;
      }
      case 'cfg': {
        const allowed = { tls: 11, login: 10, strong: 10, mfa: 10, authz: 10, safeInput: 12, waf: 12, rateLimit: 15, lb: 15, pc2Admin: 13 };
        need(a.key in allowed && allowed[a.key] <= w.stage, 'この設定はまだ使えません。');
        if (a.key === 'tls') need(!!svcHost(w, 'web'), 'Webサーバーに証明書を入れます。先にWebサーバーを用意しましょう。');
        if (['login', 'strong', 'mfa', 'authz', 'safeInput'].includes(a.key)) need(!!svcHost(w, 'orders'), '注文アプリの設定です。先に注文アプリを用意しましょう。');
        if (a.key === 'authz' && a.value) need(w.cfg.login, '「だれか」が分からないと持ち主を確かめられません。先にログイン（認証）を有効にしましょう。');
        if (['waf', 'rateLimit', 'lb'].includes(a.key)) need(!!dev(w, 'rt'), 'ルーターの機能です。');
        w.cfg[a.key] = !!a.value; if (a.key === 'login' && !a.value) { w.cfg.authz = false; w.cfg.strong = false; w.cfg.mfa = false; }
        break;
      }
      case 'patch': { const h = svcHost(w, 'web'); need(h, 'Webサーバーが入っていません。'); need(w.stage >= 12, '更新はステージ12から行えます。'); need(w.stage > 12 || w.attacks.T06?.impactSeen, '更新すると元に戻せません。先に模擬攻撃「機器の乗っ取り」で、古いままだと何が起きるかを確かめましょう。'); need(h.sw.web.ver !== WEB_LATEST, 'すでに最新です。'); h.sw.web.ver = WEB_LATEST; w.webVer = WEB_LATEST; break; }
      case 'link': { need(a.from === 'orders' && a.to === 'dbms', 'この組み合わせは連携できません。'); need(svcHost(w, 'orders') && svcHost(w, 'dbms'), '注文アプリとDBMSの両方が必要です。'); need(!w.appLinks.some(l => l.from === a.from && l.to === a.to), 'すでに連携しています。'); w.appLinks.push({ from: a.from, to: a.to }); break; }
      case 'unlink': w.appLinks = w.appLinks.filter(l => !(l.from === a.from && l.to === a.to)); break;
      case 'dbImport': {
        need(run(w, 'dbms'), 'DBMSが動いていません。'); need(!w.db.created, 'すでに表を作ってあります。');
        // 来店カードの行（来店：名前（メモ））を優先。ステージ03を自由入力だけでクリアした場合は、名簿の各行を1件として取り込む
        const visit = w.roster.filter(l => /^来店：/.test(l));
        const rows = (visit.length ? visit : w.roster).map(l => { const m = l.replace(/^来店：/, '').match(/^(.*?)(?:（(.*)）)?$/); return { name: m[1].slice(0, 30), note: (m[2] || (visit.length ? '' : '名簿から')).slice(0, 30) }; }).filter(r => r.name);
        need(rows.length > 0, '名簿が空です。');
        const seenNames = new Set(); const uniq = rows.filter(r => !seenNames.has(r.name) && seenNames.add(r.name));
        w.db.customers = uniq.map((r, i) => ({ id: 'c' + (i + 1), name: r.name, note: r.note, visits: r.note.match(/(\d+)回目/)?.[1] || '1' }));
        w.db.created = true; w.db.baseline = clone(w.db.customers); break;
      }
      case 'dbUpdate': {
        need(run(w, 'dbms') && w.db.created, 'DBMSが動いていて、表があるときに更新できます。'); need(/^\d{1,2}$/.test(String(a.visits)), '来店回数は数字で入れましょう。');
        w.db.undo = clone(w.db.customers);
        if (a.where === 'all') w.db.customers.forEach(c => { c.visits = String(a.visits); });
        else { const c = w.db.customers.find(c => c.id === a.where); need(c, '更新する行を選びましょう。'); c.visits = String(a.visits); }
        break;
      }
      case 'dbRollback': need(w.db.undo, '取り消せる更新がありません。'); w.db.customers = w.db.undo; w.db.undo = null; break;
      case 'hypervisor': need(d?.type === 'host', '仮想化ホストに入れましょう。'); return apply(w, { op: 'install', id: a.id, svc: 'hypervisor' }, pcState);
      case 'createVm': {
        need(d?.type === 'host' && d.sw.hypervisor?.run, 'ハイパーバイザーが動いている仮想化ホストに作ります。');
        const al = { cpu: +a.cpu, ram: +a.ram, disk: +a.disk }; need(['cpu', 'ram', 'disk'].every(k => Number.isInteger(al[k]) && al[k] > 0), '割り当てを数で選びましょう。');
        const cur = vmAlloc(w, d.id), hv = used(w, d), rows = ['cpu', 'ram', 'disk'].map(k => ({ label: k === 'cpu' ? 'CPUコア' : k === 'ram' ? 'メモリ(GB)' : '保存容量(GB)', need: String(cur[k] + hv[k] + al[k]), actual: String(d.res[k]), ok: cur[k] + hv[k] + al[k] <= d.res[k] }));
        need(rows.every(r => r.ok), '仮想化ホストの資源を超えて割り当てることはできません。', rows);
        const n = Object.values(w.devices).filter(v => v.type === 'vm').length + 1; need(n <= 4, '仮想マシンは4台までにしましょう。');
        // 削除で空いた番号を再利用しても、残っているVMは上書きしない
        let k = 1; while (w.devices['vm' + k]) k++; const id = 'vm' + k; w.devices[id] = { id, type: 'vm', name: a.name ? String(a.name).slice(0, 12) : `VM-${k}`, asset: 'vm', hostId: d.id, cell: d.cell, zone: d.zone, power: true, ip: null, gw: null, dns: null, sw: {}, files: [], alloc: al, ports: 0 };
        break;
      }
      case 'deleteVm': need(d?.type === 'vm' && !Object.keys(d.sw).length, '中のソフトを移してから削除しましょう。'); delete w.devices[d.id]; break;
      case 'test': {
        const T = TESTS[a.test]; need(T, '試す操作がありません。');
        const r = T.run(w); w.results[a.test] = { ...r, rev: w.rev };
        if (a.test === 'order' && r.outcome === 'delivered') w.db.orders.push({ id: 'o' + (++w.serial), owner: 'A', item: ['焼き菓子セット', 'コーヒー豆', '紅茶の詰め合わせ'][w.serial % 3], note: `${custName(w, 'A')}の注文` });
        if (/share_.*srv/.test(a.test) && r.outcome !== 'delivered' && ['N06_no_listener', 'N07_power'].includes(r.code) && rosterHost(w).type !== 'pc') w.obs.serverDown = true;
        return { result: w.results[a.test] };
      }
      case 'attack': {
        const A = ATTACKS[a.attack]; need(A, '模擬攻撃が選ばれていません。');
        const r = A.run(w); const prev = w.attacks[a.attack] || {};
        w.attacks[a.attack] = { ...r, rev: w.rev, impactSeen: prev.impactSeen || r.status === 'impact', before: prev.before || (r.status === 'impact' ? r : null) };
        for (const x of Object.values(w.devices)) if (x.effects) x.effects = x.effects.filter(e => e === 'malware');
        if (r.status === 'impact' && r.at && dev(w, r.at)) { const t = dev(w, r.at); t.effects = [...new Set([...(t.effects || []), r.effect])]; }
        return { result: w.attacks[a.attack] };
      }
      case 'audit': {
        need(w.stage >= 15, '総合診断はステージ15で行います。');
        const out = { rev: w.rev, tests: {}, attacks: {} };
        for (const t of AUDIT.tests) { const r = TESTS[t].run(w); out.tests[t] = { ok: TESTS[t].expect === 'blocked' ? r.outcome === 'blocked' : r.outcome === 'delivered', msg: r.events.slice(-1)[0]?.msg || '' }; w.results[t] = { ...r, rev: w.rev }; }
        for (const t of AUDIT.attacks) { const r = ATTACKS[t].run(w); out.attacks[t] = { ok: r.status === 'blocked', status: r.status, msg: r.summary }; const prev = w.attacks[t] || {}; w.attacks[t] = { ...r, rev: w.rev, impactSeen: prev.impactSeen || r.status === 'impact', before: prev.before || (r.status === 'impact' ? r : null) }; }
        out.ok = Object.values(out.tests).every(x => x.ok) && Object.values(out.attacks).every(x => x.ok);
        w.audit = out; return { result: out };
      }
      default: throw new Rejected('未対応の操作です。');
    }
    touch(w); return {};
  }

  /* ---------- 公開する関数 ---------- */
  function checks(w) { const safe = f => { try { return !!f(w); } catch (e) { return false; } }; return (CHECKS[w.stage] || []).map(([id, f]) => ({ id: `${String(w.stage).padStart(2, '0')}-${id}`, ok: safe(f) })); }
  function validate(w) {
    need(w && w.v === 1 && Number.isInteger(w.stage) && w.stage >= 4 && w.stage <= 15 && w.devices && w.devices.pc1 && Array.isArray(w.links) && Array.isArray(w.forwards) && w.fw && w.cfg && w.db && w.results && w.attacks && w.obs, '世界のセーブデータが不正です。');
    for (const d of Object.values(w.devices)) need(typeof d.id === 'string' && Array.isArray(d.cell) && d.sw && typeof d.sw === 'object', '機器の情報が不正です。');
    for (const l of w.links) need(w.devices[l.a] && w.devices[l.b], '配線の情報が不正です。');
    return true;
  }
  return { init, enter, apply: (w, a, pc) => { try { const r = apply(w, a, pc); return { ok: true, ...r }; } catch (e) { if (e instanceof Rejected) return { ok: false, error: e.message, rows: e.rows }; throw e; } },
    checks, validate, reach, segment, routerIfFor, used, capacity, vmAlloc, svcHost, rosterHost, TESTS, ATTACKS, ITEMS, ITEM_ID, SVC, PROTO, ZONES, RT, ISP_DNS, WEB_LATEST, COLS, ROWS, AUDIT };
}
if (typeof module !== 'undefined') module.exports = { createWorld };
