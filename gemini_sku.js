/*
 * gemini_sku.js
 * Doi SKU Google One / Gemini trong body, VA che do DO (sniff) de tim SKU that.
 * Chay tren Shadowrocket / Surge / Loon / Quantumult X (script-response-body)
 * va Proxypin neu no ho tro API kieu Surge ($request / $response / $done).
 *
 * ============ CACH DUNG ============
 * 1) DO truoc:  dat SNIFF: true, REWRITE: false  -> no chi bao SKU no thay, khong sua gi.
 *    Mo trang mua hang, bam mua 1 lan -> no hien thong bao "SKU MOI: xxx".
 *    (Khong thay thong bao thi xem log / console cua app proxy.)
 * 2) Dan chuoi that vao MAP o duoi, roi dat lai SNIFF: false, REWRITE: true.
 * ============ LUU Y ============
 * Chuoi goc phai la chuoi THAT bat duoc, khong doan. Doan sai = khong an.
 */

var CONFIG = {
  REWRITE: true,        // doi SKU theo MAP
  SNIFF: false,         // do SKU that (dat true khi dang mo)
  NOTIFY: true,         // hien thong bao khi do duoc SKU moi (tat neu thay phien)
  SNIFF_ALL_HOSTS: false, // true = do ca host khong phai Google/Apple
  HOSTS: [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googleapis.cn",
    "android.com",
    "apple.com"
  ]
};

// ============ SUA O DAY ============
// Chon 1 trong 2 kieu doi (bo comment nhom may muon dung, comment nhom con lai).
var MAP = [
  // --- Kieu A: doi sang goi "_eft" ---
  ["g1.ios.ai.2tb.m.1month_ip_90p.acq", "g1.ios.2tb.ai.m.1month_eft"],
  ["g1.ios.ai.2tb.m.1month_ip_90p", "g1.ios.2tb.ai.m.1month_eft"]

  // --- Kieu B: doi sang goi 3 thang (bo dau // o duoi neu muon dung kieu B) ---
  // ,["g1.ios.ai.2tb.m.1month_ip_90p.acq", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
  // ,["com.google.gemini.2tb.ai.m.1month_ip_99p", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
  // ,["com.google.gemini.2tb.ai.m.1month_ip_90p", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
];

// Regex nhan dien chuoi giong productId (dung cho che do DO)
var SKU_REGEX = [
  /g1\.(?:ios|android|web|pc)\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.google\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.android\.vending\.[A-Za-z0-9_.\-]{4,}/g,
  /[A-Za-z0-9][A-Za-z0-9_.\-]{4,}_(?:ip_\d+p|eft)(?:\.(?:acq|buy|sub|base))?/g
];

// Thay chuoi trong 1 string, tra ve [chuoi_moi, so_lan]
function subStr(s) {
  var out = s, hits = 0;
  for (var i = 0; i < MAP.length; i++) {
    var from = MAP[i][0], to = MAP[i][1];
    if (from && out.indexOf(from) !== -1) {
      var parts = out.split(from);
      hits += parts.length - 1;
      out = parts.join(to);
    }
  }
  return [out, hits];
}

// Duyet de quy JSON: thay trong value va key
function walk(node) {
  if (Array.isArray(node)) {
    var arr = new Array(node.length);
    for (var i = 0; i < node.length; i++) arr[i] = walk(node[i]);
    return arr;
  }
  if (node && typeof node === "object") {
    var o = {};
    for (var k in node) {
      if (!Object.prototype.hasOwnProperty.call(node, k)) continue;
      var nk = subStr(k);
      o[nk[0]] = walk(node[k]);
    }
    return o;
  }
  if (typeof node === "string") return subStr(node)[0];
  return node;
}

function countAll(node) {
  var n = 0;
  if (Array.isArray(node)) {
    for (var i = 0; i < node.length; i++) n += countAll(node[i]);
  } else if (node && typeof node === "object") {
    for (var k in node) {
      if (!Object.prototype.hasOwnProperty.call(node, k)) continue;
      n += subStr(k)[1] + countAll(node[k]);
    }
  } else if (typeof node === "string") {
    n += subStr(node)[1];
  }
  return n;
}

// ================== CHE DO DO (SNIFF) ==================
function hostOk(url) {
  if (CONFIG.SNIFF_ALL_HOSTS) return true;
  var u = (url || "").toLowerCase();
  for (var i = 0; i < CONFIG.HOSTS.length; i++) {
    if (u.indexOf(CONFIG.HOSTS[i]) !== -1) return true;
  }
  return false;
}

function findSkus(text) {
  var found = [], seen = {};
  for (var i = 0; i < SKU_REGEX.length; i++) {
    var re = SKU_REGEX[i];
    re.lastIndex = 0;
    var m;
    while ((m = re.exec(text)) !== null) {
      var s = m[0].replace(/[.,;"'\\]+$/, "");
      if (s.length >= 8 && !seen[s]) {
        seen[s] = 1;
        found.push(s);
      }
    }
  }
  return found;
}

function storeGet(key) {
  try {
    if (typeof $persistentStore !== "undefined" && $persistentStore) {
      return $persistentStore.read(key) || "";
    }
  } catch (e) {}
  return "";
}

function storeSet(key, val) {
  try {
    if (typeof $persistentStore !== "undefined" && $persistentStore) {
      $persistentStore.write(val, key);
    }
  } catch (e) {}
}

function notify(title, sub, body) {
  if (!CONFIG.NOTIFY) return;
  try {
    if (typeof $notify !== "undefined") {
      $notify(title, sub, body);
      return;
    }
  } catch (e) {}
  console.log("[sniff] " + title + " | " + sub + " | " + body);
}

function sniff(url, body) {
  if (!hostOk(url)) return;
  if (typeof body !== "string") return;

  var cands = findSkus(body);
  if (!cands.length) return;

  var raw = storeGet("gemini_sku_seen");
  var seen = {};
  if (raw) {
    try {
      var arr = JSON.parse(raw);
      for (var i = 0; i < arr.length; i++) seen[arr[i]] = 1;
    } catch (e) {}
  }

  var isNew = [];
  for (var j = 0; j < cands.length; j++) {
    if (!seen[cands[j]]) {
      seen[cands[j]] = 1;
      isNew.push(cands[j]);
    }
  }

  if (isNew.length) {
    var keys = [];
    for (var k in seen) {
      if (Object.prototype.hasOwnProperty.call(seen, k)) keys.push(k);
    }
    // giu toi da 300 muc cho nhe
    if (keys.length > 300) keys = keys.slice(keys.length - 300);
    storeSet("gemini_sku_seen", JSON.stringify(keys));

    for (var n = 0; n < isNew.length; n++) {
      console.log("[gemini_sku][sniff] SKU MOI: " + isNew[n] + "  <- " + url);
    }
    notify(
      "SKU mới: " + isNew[0],
      isNew.length + " SKU mới",
      isNew.join("\n") + "\n\n(dán vào MAP trong gemini_sku.js)"
    );
  } else {
    console.log("[gemini_sku][sniff] " + cands.length + " SKU (da thay truoc do) <- " + url);
  }
}

// ============================ MAIN ============================
(function () {
  var isResp = typeof $response !== "undefined" && $response !== null;
  var msg = isResp ? $response : $request;
  var body = msg && msg.body ? msg.body : null;
  var url = "";
  try {
    if (msg && msg.url) url = msg.url;
    else if (typeof $request !== "undefined" && $request && $request.url) url = $request.url;
  } catch (e) {}

  if (!body) {
    $done({});
    return;
  }

  // che do DO: chi bao, khong sua gi
  if (CONFIG.SNIFF) {
    try {
      sniff(url, body);
    } catch (e) {
      console.log("[gemini_sku][sniff] loi: " + e);
    }
    $done({});
    return;
  }

  if (!CONFIG.REWRITE) {
    $done({});
    return;
  }

  // 1) thu JSON truoc (an toan, khong lam hong protobuf)
  try {
    var obj = JSON.parse(body);
    if (obj !== null && typeof obj === "object") {
      var hits = countAll(obj);
      if (hits > 0) {
        var nb = JSON.stringify(walk(obj));
        console.log("[gemini_sku] JSON: " + hits + " thay the");
        $done({ body: nb });
        return;
      }
      console.log("[gemini_sku] JSON nhung khong khop MAP nao");
      $done({});
      return;
    }
  } catch (e) {
    // khong phai JSON -> xuong duoi
  }

  // 2) raw string replace
  var r = subStr(body);
  if (r[1] > 0) {
    console.log("[gemini_sku] raw: " + r[1] + " thay the");
    $done({ body: r[0] });
  } else {
    $done({});
  }
})();
