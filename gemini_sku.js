/*
 * gemini_sku.js
 * Google One / Gemini SKU rewrite + optional SKU sniffing.
 *
 * Shadowrocket / Surge / Loon / Quantumult X (script-response-body style).
 * Proxypin may work if it supports the same $request/$response/$done APIs.
 *
 * SAFETY NOTES:
 * - JSON responses are parsed and rewritten recursively (keys + values).
 * - Non-JSON rewriting is restricted to text content types.
 * - Binary/protobuf responses are never raw-string-rewritten.
 * - Host matching uses exact host or subdomain boundaries.
 */

var CONFIG = {
  REWRITE: true,
  SNIFF: false,
  NOTIFY: true,
  SNIFF_ALL_HOSTS: false,
  HOSTS: [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googleapis.cn",
    "android.com",
    "apple.com"
  ],

  // Raw replacement is allowed only for these text-like response types.
  // JSON is handled separately above this check.
  RAW_TEXT_TYPES: [
    "text/",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/xhtml+xml",
    "application/x-www-form-urlencoded"
  ]
};

// ============ EDIT MAP HERE ============
var MAP = [
  // Kieu A: doi sang goi "_eft"
  ["g1.ios.ai.2tb.m.1month_ip_90p.acq", "g1.ios.2tb.ai.m.1month_eft"],
  ["g1.ios.ai.2tb.m.1month_ip_90p", "g1.ios.2tb.ai.m.1month_eft"]

  // Kieu B: bo comment cac dong duoi neu muon dung goi 3 thang
  // ,["g1.ios.ai.2tb.m.1month_ip_90p.acq", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
  // ,["com.google.gemini.2tb.ai.m.1month_ip_99p", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
  // ,["com.google.gemini.2tb.ai.m.1month_ip_90p", "com.google.gemini.2tb.ai.m.3month_ip_99p"]
];

// Regex nhan dien chuoi giong productId (dung cho che do SNIFF)
var SKU_REGEX = [
  /g1\.(?:ios|android|web|pc)\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.google\.[A-Za-z0-9_.\-]{4,}/g,
  /com\.android\.vending\.[A-Za-z0-9_.\-]{4,}/g,
  /[A-Za-z0-9][A-Za-z0-9_.\-]{4,}_(?:ip_\d+p|eft)(?:\.(?:acq|buy|sub|base))?/g
];

function subStr(s) {
  var out = s, hits = 0;
  for (var i = 0; i < MAP.length; i++) {
    var from = MAP[i][0], to = MAP[i][1];
    if (typeof from !== "string" || !from) continue;
    if (typeof to !== "string") continue;
    if (out.indexOf(from) !== -1) {
      var parts = out.split(from);
      hits += parts.length - 1;
      out = parts.join(to);
    }
  }
  return [out, hits];
}

/*
 * Rewrite JSON safely.
 * A null-prototype object safely supports keys such as "__proto__".
 * If rewritten keys collide, abort the whole JSON rewrite rather than
 * silently overwriting one of the original properties.
 */
function walk(node) {
  if (Array.isArray(node)) {
    var arr = new Array(node.length);
    for (var i = 0; i < node.length; i++) arr[i] = walk(node[i]);
    return arr;
  }

  if (node && typeof node === "object") {
    var o = Object.create(null);
    for (var k in node) {
      if (!Object.prototype.hasOwnProperty.call(node, k)) continue;

      var newKey = subStr(k)[0];
      if (Object.prototype.hasOwnProperty.call(o, newKey)) {
        throw new Error("JSON key collision after SKU rewrite: " + newKey);
      }
      o[newKey] = walk(node[k]);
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

function getHeader(headers, wanted) {
  if (!headers) return "";
  var target = wanted.toLowerCase();

  for (var k in headers) {
    if (Object.prototype.hasOwnProperty.call(headers, k) &&
        k.toLowerCase() === target) {
      return String(headers[k] || "");
    }
  }
  return "";
}

function getContentType(msg) {
  var headers = msg && msg.headers ? msg.headers : null;
  return getHeader(headers, "content-type").toLowerCase();
}

function isTextContentType(contentType) {
  if (!contentType) return false; // Unknown type: fail closed.
  for (var i = 0; i < CONFIG.RAW_TEXT_TYPES.length; i++) {
    if (contentType.indexOf(CONFIG.RAW_TEXT_TYPES[i]) === 0) return true;
  }
  return false;
}

function getHost(url) {
  var s = String(url || "");
  var m = s.match(/^[a-z][a-z0-9+.-]*:\/\/([^\/?#:]+)(?::\d+)?/i);
  return m ? m[1].toLowerCase() : "";
}

function hostOk(url) {
  if (CONFIG.SNIFF_ALL_HOSTS) return true;

  var host = getHost(url);
  if (!host) return false;

  for (var i = 0; i < CONFIG.HOSTS.length; i++) {
    var allowed = CONFIG.HOSTS[i].toLowerCase();
    if (host === allowed || host.slice(-(allowed.length + 1)) === "." + allowed) {
      return true;
    }
  }
  return false;
}

function findSkus(text) {
  var found = [], seen = Object.create(null);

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
      // Defensive guard for any future zero-length regex.
      if (m[0].length === 0) re.lastIndex++;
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
  if (!hostOk(url) || typeof body !== "string") return;

  var cands = findSkus(body);
  if (!cands.length) return;

  var raw = storeGet("gemini_sku_seen");
  var seen = Object.create(null);

  if (raw) {
    try {
      var arr = JSON.parse(raw);
      if (Array.isArray(arr)) {
        for (var i = 0; i < arr.length; i++) seen[arr[i]] = 1;
      }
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

    if (keys.length > 300) keys = keys.slice(keys.length - 300);
    storeSet("gemini_sku_seen", JSON.stringify(keys));

    for (var n = 0; n < isNew.length; n++) {
      console.log("[gemini_sku][sniff] SKU MOI: " + isNew[n] + " <- " + url);
    }

    notify(
      "SKU mới: " + isNew[0],
      isNew.length + " SKU mới",
      isNew.join("\n") + "\n\n(dán vào MAP trong gemini_sku.js)"
    );
  } else {
    console.log("[gemini_sku][sniff] " + cands.length +
      " SKU (đã thấy trước đó) <- " + url);
  }
}

// ============================ MAIN ============================
(function () {
  var isResp = typeof $response !== "undefined" && $response !== null;
  var msg = isResp ? $response : $request;
  var body = msg && typeof msg.body === "string" ? msg.body : "";
  var url = "";

  try {
    if (msg && msg.url) url = msg.url;
    else if (typeof $request !== "undefined" && $request && $request.url) {
      url = $request.url;
    }
  } catch (e) {}

  if (!isResp || !body || !hostOk(url)) {
    $done({});
    return;
  }

  var contentType = getContentType(msg);

  // SNIFF only observes the response and never modifies it.
  if (CONFIG.SNIFF) {
    try {
      if (contentType.indexOf("json") !== -1 || isTextContentType(contentType)) {
        sniff(url, body);
      }
    } catch (e) {
      console.log("[gemini_sku][sniff] error: " + e);
    }
    $done({});
    return;
  }

  if (!CONFIG.REWRITE) {
    $done({});
    return;
  }

  // 1) Try JSON first. Never fall through to raw replacement for JSON.
  try {
    var obj = JSON.parse(body);
    if (obj !== null && typeof obj === "object") {
      var hits = countAll(obj);
      if (hits > 0) {
        try {
          var rewritten = JSON.stringify(walk(obj));
          console.log("[gemini_sku] JSON: " + hits + " replacement(s)");
          $done({ body: rewritten });
        } catch (collisionError) {
          console.log("[gemini_sku] JSON rewrite skipped: " + collisionError);
          $done({});
        }
      } else {
        $done({});
      }
      return;
    }
  } catch (parseError) {
    // Not valid JSON. Continue only if response is explicitly text-like.
  }

  // 2) Raw replacement only for explicitly text-like content.
  // Missing/unknown content-type and binary/protobuf are left untouched.
  if (!isTextContentType(contentType)) {
    $done({});
    return;
  }

  var result = subStr(body);
  if (result[1] > 0) {
    console.log("[gemini_sku] raw text: " + result[1] + " replacement(s)");
    $done({ body: result[0] });
  } else {
    $done({});
  }
})();
