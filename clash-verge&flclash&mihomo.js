/**
 * Mihomo 节点池覆写脚本 v8.6（深度审查 · 零损失重构优化版 · 路径/字段加固）
 * 适配：mihomo / FlClash / Clash Verge
 * 运行环境：mihomo 覆写脚本（goja JS 引擎），语法下限与 v8.3 保持一致
 */
"use strict";

(() => {
  const root = (typeof globalThis !== "undefined") ? globalThis :
               (typeof global !== "undefined") ? global :
               (typeof window !== "undefined") ? window :
               (typeof self !== "undefined") ? self : {};

  if (typeof root.console === "undefined") {
    root.console = { log: ()=>{}, info: ()=>{}, warn: ()=>{}, error: ()=>{}, debug: ()=>{} };
  }

  const ENV_OVERRIDE = null; // "desktop" | "mobile" | null

  const ENV_PROFILE = (() => {
    const isMihomo = typeof log === "function";
    const hasProcess = root.process != null && typeof root.process.versions === "object";
    const isVerge = typeof root.__VERGE !== "undefined" || typeof root.__verge_module !== "undefined";
    const ua = (typeof navigator !== "undefined" && navigator && navigator.userAgent) || "";
    const isFlClash = /flclash/i.test(ua) || (hasProcess && !isVerge);
    const mobileHint = /android|iphone|ipad|ipod/i.test(ua)
      || (typeof Java !== "undefined") || (typeof Android !== "undefined");
    const isMobile = ENV_OVERRIDE ? ENV_OVERRIDE === "mobile" : mobileHint;
    const platform = isVerge ? "Clash Verge" : isFlClash ? "FlClash" : isMihomo ? "Mihomo" : "Unknown";
    return Object.freeze({
      isMihomo, isVerge, isFlClash, isMobile, platform,
      // v8.5：find-process-mode 统一收敛为 strict（mihomo 默认值）。always 在非管理员身份运行的 FlClash/Verge 下会逐连接做
      // 进程查找，既拖慢连接、也常因权限不足刷出告警，是覆写后“莫名卡顿/报错”的常见来源。
      processMode: isMobile ? "off" : "strict",
      geoMode: !isMobile,
      quicSniff: !isMobile,
      version: "v8.6"
    });
  })();

  const CONSTANTS = Object.freeze({
    RE: {
      GH_RAW: /raw\.githubusercontent\.com\/([^\/]+)\/([^\/]+)\/([^\/]+)\/(.+)/,
      GH_RELEASE: /github\.com\/([^\/]+)\/([^\/]+)\/releases\/download\/([^\/]+)\/(.+)/,
      URL_MASK: /([?&](?:token|key|auth|password|passwd|pwd|secret|access_token|api_key|session_id|credential|passphrase)=)[^&\s]+/i,
      URL_USERINFO: /(\/\/)[^\/@\s]+@/g,
      JSON_SECRET_MASK: /("(?:password|passwd|pwd|uuid|psk|secret|token|auth|auth-str|auth_str|private-key|private_key|api_key|access_token)"\s*:\s*")[^"]*"/gi,
      VETO: /Maintenance|\bDown\b|\bFix\b|Expired|\bError\b|\bTimeout\b|故障|维护|离线|过期|到期/i,
      LATENCY: /(\d+)ms/i,
      RATE: /(\d+\.?\d*)x|(\d+\.?\d*)倍/i,
      IP: /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)$/
    },
    TIME: { DAY: 86400000 },
    SAFE_PORTS: Object.freeze(new Set([80,443,2052,2053,2082,2083,2086,2087,2095,2096,8080,8081,8088,8443,8880])),
    // v8.5：补齐 mihomo 内核已支持但在 v8.4 白名单中缺失的协议，避免这些节点在 AI 评分阶段被整体丢弃
    ALLOWED_PROTOCOLS: Object.freeze(new Set(['vmess','vless','trojan','hysteria','hysteria2','tuic','ss','ssr','wireguard','masque','openvpn','snell','anytls'])),
    BUILTIN_OUTBOUNDS: Object.freeze(new Set(["DIRECT","REJECT","REJECT-DROP","PASS","PASS-RULE","COMPATIBLE","GLOBAL"])),
    PROVIDER_BEHAVIORS: Object.freeze(new Set(["domain","ipcidr","classical"])),
    PROVIDER_FORMATS: Object.freeze(new Set(["mrs","yaml","text"])),
    SAMPLE_SIZE: { BEST: 400, PREMIUM: 300 },
    TARGET_COUNT: { BEST_RATIO: 0.15, PREMIUM: 100, MAX: 500, MIN: 5 },
    SCORE: { EXCELLENT: 85, GOOD: 70, MIN: 55 },
    SIZE: { REGION_CACHE_MAX: 5000, STATS_MAX: 2000 },
    MAX_INPUT_PROXIES: 10000
  });

  const Logger = (() => {
    const LEVELS = { DEBUG: 0, INFO: 1, WARN: 2, ERROR: 3 };
    let currentLevel = 1;
    const MASK_ALL = new RegExp(CONSTANTS.RE.URL_MASK.source, "gi");
    const USERINFO_ALL = CONSTANTS.RE.URL_USERINFO;
    const JSON_MASK = CONSTANTS.RE.JSON_SECRET_MASK;
    function sanitize(arg) {
      let s;
      if (arg == null) s = String(arg);
      else if (arg instanceof Error) s = `${arg.name}: ${arg.message}`;
      else if (typeof arg === "object") {
        try { s = JSON.stringify(arg) || "[Obj]"; } catch { return "[Obj]"; }
        s = s.replace(JSON_MASK, "$1***\"");
      } else s = String(arg);
      s = s.replace(MASK_ALL, "$1***");
      s = s.replace(USERINFO_ALL, "$1***@");
      const limit = typeof arg === "object" ? 300 : 500;
      return s.length > limit ? s.substring(0, limit) + "…" : s;
    }
    function emit(level, ctx, args) {
      if (LEVELS[level] < currentLevel) return;
      const msg = `[${level}][${ctx||"Core"}] ${args.map(sanitize).join(" ")}`;
      if (typeof log === "function") log(msg);
      else if (root.console && typeof root.console.log === "function") root.console.log(msg);
    }
    return {
      error: (c, ...a) => emit("ERROR", c, a),
      info:  (c, ...a) => emit("INFO", c, a),
      warn:  (c, ...a) => emit("WARN", c, a),
      debug: (c, ...a) => emit("DEBUG", c, a)
    };
  })();

  const isPlainObject = (o) => Object.prototype.toString.call(o) === "[object Object]";
  const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const isProtoKey = (k) => k === "__proto__" || k === "constructor" || k === "prototype";
  // 预计算 Object.prototype 上的属性名（小写），用于以 O(1) 拒绝伪装成协议名的原型键
  const PROTO_PROP_KEYS = Object.freeze(new Set(Object.getOwnPropertyNames(Object.prototype).map((k) => k.toLowerCase())));
  const safeSetProp = (obj, k, v) => {
    if (k === "__proto__") Object.defineProperty(obj, k, { value: v, enumerable: true, writable: true, configurable: true });
    else obj[k] = v;
  };

  const GROUP_BASE = Object.freeze({
    interval: 600,
    timeout: 3000,
    url: "https://www.gstatic.com/generate_204",
    lazy: false,
    "max-failed-times": 2,
    "expected-status": "204",
    "exclude-filter": "",
    "exclude-type": "",
    "include-all": false
  });

  // 带 g/y 标志的正则 .test() 会因 lastIndex 残留而时真时假，统一走无状态测试
  const reTest = (re, s) => {
    if (re.global || re.sticky) re.lastIndex = 0;
    return re.test(s);
  };

  const _ID_CACHE = new WeakMap();
  const Utils = {
    deepClone(obj) {
      if (!obj || typeof obj !== "object") return obj;
      if (!isPlainObject(obj) && !Array.isArray(obj)) return obj;
      const seen = new Map();
      const clone = (src) => {
        if (src == null || typeof src !== "object") return src;
        const isArr = Array.isArray(src);
        if (!isArr && !isPlainObject(src)) return src;
        const hit = seen.get(src);
        if (hit !== undefined) return hit;
        const out = isArr ? [] : {};
        seen.set(src, out);
        if (isArr) {
          for (let i = 0; i < src.length; i++) {
            if (!hasOwn(src, i)) continue;
            const v = src[i];
            out[i] = (v !== null && typeof v === "object") ? clone(v) : v;
          }
          return out;
        }
        const keys = Object.keys(src);
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i], v = src[k];
          safeSetProp(out, k, (v !== null && typeof v === "object") ? clone(v) : v);
        }
        return out;
      };
      return clone(obj);
    },
    mergeDefaults(target, src) {
      if (!src || typeof src !== "object") return target;
      const keys = Object.keys(src);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        if (k === "__proto__") continue;
        const tv = hasOwn(target, k) ? target[k] : undefined;
        const sv = src[k];
        if (tv == null) {
          safeSetProp(target, k, (sv !== null && typeof sv === "object") ? Utils.deepClone(sv) : sv);
        } else if (isPlainObject(tv) && isPlainObject(sv)) {
          Utils.mergeDefaults(tv, sv);
        }
      }
      return target;
    },
    unique(arr) {
      if (!Array.isArray(arr)) return arr;
      return [...new Set(arr)];
    },
    safeFilePath(name) {
      let s = String(name || "").replace(/[^a-zA-Z0-9_\-.]/g, "_");
      // v8.6：纯点名称（"." / ".." / "..."）在路径拼接下具备越界或隐藏文件语义，统一替换为下划线
      if (/^\.+$/.test(s)) s = s.replace(/\./g, "_");
      if (s.length <= 80) return s;
      const dot = s.lastIndexOf(".");
      if (dot > 0 && s.length - dot <= 10) return s.substring(0, 80 - (s.length - dot)) + s.substring(dot);
      return s.substring(0, 80);
    },
    // v8.6：只清洗存在越界风险的相对路径（.. 段 / 绝对路径 / 反斜杠 / 盘符 / 控制字符）；
    // 正常的相对路径（如 ./proxy_provider/prov.yaml）原样返回，保证零行为变化
    safeRelPath(p) {
      if (typeof p !== "string") return p;
      const dangerous = p.indexOf("\\") !== -1 || p.indexOf("..") !== -1 || p.charAt(0) === "/" ||
        /^[A-Za-z]:/.test(p) || /[\u0000-\u001f]/.test(p);
      if (!dangerous) return p;
      const cleaned = p.replace(/\\/g, "/").replace(/[\u0000-\u001f]/g, "");
      const parts = cleaned.replace(/^[A-Za-z]:/, "").replace(/^\/+/, "").split("/")
        .filter((seg) => seg && seg !== "." && seg !== "..");
      // 只保留最后一段文件名并做白名单清洗，避免通过危险 path 覆盖 home 目录内其它文件
      return parts.length ? Utils.safeFilePath(parts[parts.length - 1]) : "";
    },
    nodeId(proxy) {
      if (!proxy) return "";
      if (typeof proxy === "string") return `[str]${proxy}`;
      const c = _ID_CACHE.get(proxy);
      if (c && c.n === proxy.name && c.s === proxy.server && c.p === proxy.port) return c.id;
      const id = `${proxy.name || ""}|${proxy.server || ""}|${proxy.port != null ? proxy.port : ""}`;
      _ID_CACHE.set(proxy, { n: proxy.name, s: proxy.server, p: proxy.port, id });
      return id;
    },
    cloneNodes(list) {
      if (!Array.isArray(list)) return list;
      const out = new Array(list.length);
      for (let i = 0; i < list.length; i++) {
        const p = list[i];
        out[i] = (p && typeof p === "object" && !Array.isArray(p)) ? { ...p } : p;
      }
      return out;
    },
    getProxyGroupBase() { return { ...GROUP_BASE }; },
    regexToMihomo(re) {
      if (re == null) return "";
      try {
        if (re instanceof RegExp) return (re.ignoreCase ? "(?i)" : "") + re.source;
        return String(re.source || re).replace(/^\//,"").replace(/\/[gimsuy]*$/,"");
      }
      catch { return String(re); }
    }
  };

  const MIRRORS = Object.freeze({
    JSDELIVR: "https://cdn.jsdelivr.net/gh/",
    GH_PROXY: "https://gh-proxy.com/",
    MIRRORED: Object.freeze(["cdn.jsdelivr.net/", "gh-proxy.com/", "ghproxy.net/"])
  });

  const RAW_VIA_GH_PROXY = Object.freeze(["acl4ssr", "blackmatrix7"]);

  const GH_PROXY = {
    transform(url) {
      if (!url || typeof url !== "string") return url;
      const lowerUrl = url.toLowerCase();
      for (const host of MIRRORS.MIRRORED) {
        if (lowerUrl.startsWith("https://" + host) || lowerUrl.startsWith("http://" + host)) return url;
      }
      const raw = url.match(CONSTANTS.RE.GH_RAW);
      if (raw) {
        if (RAW_VIA_GH_PROXY.includes(String(raw[1]).toLowerCase())) return `${MIRRORS.GH_PROXY}${url}`;
        return `${MIRRORS.JSDELIVR}${raw[1]}/${raw[2]}@${raw[3]}/${raw[4]}`;
      }
      const rel = url.match(CONSTANTS.RE.GH_RELEASE);
      if (rel) return `${MIRRORS.GH_PROXY}${url}`;
      return url;
    }
  };

  const ICONS = Object.freeze({
    Proxy: "🎯", Premium: "💎", Direct: "🌐", Reject: "🚫",
    HK: "🇭🇰", MO: "🇲🇴", TW: "🇹🇼", SG: "🇸🇬", JP: "🇯🇵",
    KR: "🇰🇷", US: "🇺🇸", CA: "🇨🇦", GB: "🇬🇧", DE: "🇩🇪",
    FR: "🇫🇷", NL: "🇳🇱", AU: "🇦🇺", WorldMap: "🌍",
    Game: "🎮", Stream: "📺", Dev: "💻", AI: "🤖",
    Social: "💬", Search: "🔍", Apple: "🍎",
    Download: "⬇️"
  });
  const ICON_VAL = (icon) => (typeof icon === "function" ? icon() : icon) || ICONS.Proxy;

  const URLS = {
    _mirror(url) { return GH_PROXY.transform(url); },
    geox: {
      geoip:   () => URLS._mirror("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.dat"),
      geosite: () => URLS._mirror("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"),
      mmdb:    () => URLS._mirror("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"),
      asn:     () => URLS._mirror("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/GeoLite2-ASN.mmdb")
    },
    mrs(name) {
      if (!name || typeof name !== "string") return null;
      const sanitizedName = name.replace(/[^A-Za-z0-9!_\-]/g, "");
      if (!sanitizedName) return null;
      return URLS._mirror(`https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/${sanitizedName}.mrs`);
    },
    rulesets: {
      acl4ssr: {
        ban: () => URLS._mirror("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanAD.list"),
        banprogramad: () => URLS._mirror("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/BanProgramAD.list"),
        china: () => URLS._mirror("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list"),
        chinacompanyip: () => URLS._mirror("https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaCompanyIp.list")
      },
      anti_ad: () => "https://anti-ad.net/clash.yaml",
      loyalsoldier: {
        reject: () => URLS._mirror("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/reject.txt"),
        direct: () => URLS._mirror("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt"),
        cncidr: () => URLS._mirror("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/cncidr.txt"),
        applications: () => URLS._mirror("https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/applications.txt")
      },
      blackmatrix7: {
        advertising: () => URLS._mirror("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Advertising/Advertising_Domain.yaml"),
        privacy: () => URLS._mirror("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Privacy/Privacy_Classical.yaml"),
        hijacking: () => URLS._mirror("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Hijacking/Hijacking.yaml")
      }
    }
  };
  const BM7_BEHAVIOR = Object.freeze({ advertising: "domain", privacy: "classical", hijacking: "classical" });

  const REGION_TOKEN = (k) => {
    const s = String(k), esc = s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return /^[A-Za-z0-9][A-Za-z0-9 _\-]*$/.test(s) ? `(^|[^A-Za-z0-9])${esc}([^A-Za-z]|$)` : esc;
  };
  const REGION_RE = (...tokens) => new RegExp(tokens.map(REGION_TOKEN).join("|"), "i");

  const Config = {
    autoIntervention: true,
    aiOptions: { enable: true, strictMinScore: false /* true=让合格线 SCORE.MIN 真正参与筛选；默认 false 与 v8.3 行为一致 */ },
    regionOptions: {
      autoDiscover: true,
      maxRegions: 10,
      regions: [
        { name: "香港", code: "HK", regex: REGION_RE("香港","HK","Hong Kong"), icon: () => ICONS.HK },
        { name: "澳门", code: "MO", regex: REGION_RE("澳门","MO","Macau","Macao"), icon: () => ICONS.MO },
        { name: "台湾", code: "TW", regex: REGION_RE("台湾","臺灣","TW","Taiwan","台北"), icon: () => ICONS.TW },
        { name: "新加坡", code: "SG", regex: REGION_RE("新加坡","SG","Singapore","狮城"), icon: () => ICONS.SG },
        { name: "日本", code: "JP", regex: REGION_RE("日本","JP","Japan","东京","大阪","Osaka","Tokyo"), icon: () => ICONS.JP },
        { name: "韩国", code: "KR", regex: REGION_RE("韩国","韓國","KR","Korea","首尔","首爾"), icon: () => ICONS.KR },
        { name: "美国", code: "US", regex: REGION_RE("美国","美國","US","USA","United States","洛杉矶","硅谷","西雅图","圣何塞","达拉斯","纽约"), icon: () => ICONS.US },
        { name: "加拿大", code: "CA", regex: REGION_RE("加拿大","CA","Canada","多伦多","温哥华"), icon: () => ICONS.CA },
        { name: "英国", code: "GB", regex: REGION_RE("英国","英國","GB","UK","United Kingdom","伦敦","倫敦"), icon: () => ICONS.GB },
        { name: "德国", code: "DE", regex: REGION_RE("德国","德國","DE","Germany","法兰克福","法蘭克福"), icon: () => ICONS.DE },
        { name: "法国", code: "FR", regex: REGION_RE("法国","法國","FR","France","巴黎"), icon: () => ICONS.FR },
        { name: "荷兰", code: "NL", regex: REGION_RE("荷兰","荷蘭","NL","Netherlands","阿姆斯特丹"), icon: () => ICONS.NL },
        { name: "澳大利亚", code: "AU", regex: REGION_RE("澳大利亚","澳洲","AU","Australia","悉尼","雪梨"), icon: () => ICONS.AU }
      ]
    },
    ruleOptions: { acl4ssr: true, anti_ad: true, loyalsoldier: true, blackmatrix7: true,
      ruleProviderProxy: "规则下载" },
    systemForceKeys: ["allow-lan", "mode", "log-level", "unified-delay", "tcp-concurrent",
      "find-process-mode", "geodata-mode", "geo-auto-update", "geo-update-interval"],
    SERVICE_GROUPS: (() => {
      const mrs = (id, grp, geoName) => ({ id, rule: `RULE-SET,${id},${grp}`, ruleProvider: { name: id, url: () => URLS.mrs(geoName), behavior: "domain", format: "mrs" } });
      const geo = (id, grp, geoName) => ({ id, rule: `GEOSITE,${geoName},${grp}` });
      const yamlList = (id, grp, url) => ({ id, rule: `RULE-SET,${id},${grp}`, ruleProvider: { name: id, url: () => url, behavior: "classical", format: "yaml" } });
      return [
        { name: "AI 助手", icon: ICONS.AI, proxiesOrder: [], services: [
          mrs("openai","AI 助手","openai"), mrs("claude","AI 助手","anthropic")
        ]},
        { name: "流媒体", icon: ICONS.Stream, proxiesOrder: [], services: [
          mrs("youtube","流媒体","youtube"), mrs("netflix","流媒体","netflix"), mrs("disney","流媒体","disney"),
          geo("primevideo","流媒体","primevideo"), geo("hbo","流媒体","hbo"),
          geo("hulu","流媒体","hulu"), geo("tiktok","流媒体","tiktok"),
          geo("biliintl","流媒体","biliintl"), geo("bahamut","流媒体","bahamut"),
          geo("tvb","流媒体","tvb"), geo("pixiv","流媒体","pixiv")
        ]},
        { name: "金融", icon: ICONS.Premium, proxiesOrder: [], services: [
          mrs("finance","金融","category-finance")
        ]},
        { name: "下载", icon: ICONS.Download, proxiesOrder: [], services: [
          mrs("speedtest","下载","speedtest")
        ]},
        { name: "下载软件", icon: ICONS.Download, proxiesOrder: ["DIRECT","手动选择","自动选择","智能优选"], services: [
          yamlList("applications","下载软件", URLS.rulesets.loyalsoldier.applications())
        ]},
        { name: "游戏", icon: ICONS.Game, proxiesOrder: [], services: [
          mrs("steam","游戏","steam"), mrs("games","游戏","category-games")
        ]},
        { name: "开发", icon: ICONS.Dev, proxiesOrder: [], services: [
          mrs("github","开发","github"), mrs("microsoft","开发","microsoft")
        ]},
        { name: "社交通讯", icon: ICONS.Social, proxiesOrder: [], services: [
          mrs("telegram","社交通讯","telegram"), mrs("discord","社交通讯","discord"),
          mrs("whatsapp","社交通讯","whatsapp"), mrs("line","社交通讯","line"),
          geo("slack","社交通讯","slack")
        ]},
        { name: "搜索", icon: ICONS.Search, proxiesOrder: [], services: [
          mrs("google","搜索","google")
        ]},
        { name: "学术", icon: ICONS.Search, proxiesOrder: [], services: [
          mrs("scholar","学术","category-scholar-!cn")
        ]},
        { name: "音乐", icon: ICONS.Stream, proxiesOrder: [], services: [
          mrs("spotify","音乐","spotify")
        ]},
        { name: "苹果服务", icon: ICONS.Apple, proxiesOrder: [], services: [
          mrs("apple_services","苹果服务","apple")
        ]},
        { name: "浏览", icon: ICONS.WorldMap, proxiesOrder: [], services: [
          mrs("geolocation_not_cn","浏览","geolocation-!cn")
        ]}
      ];
    })(),
    common: {
      defaultProxyGroups: [
        { name: "国内网站", proxies: ["DIRECT", "手动选择"], icon: ICONS.Direct },
        { name: "广告拦截", proxies: ["REJECT"], icon: ICONS.Reject }
      ],
      postRules: []
    },
    coreSets: [
      { name: "acl4ssr_china", group: "acl4ssr", url: () => URLS.rulesets.acl4ssr.china(), target: "国内网站", behavior: "classical" },
      { name: "acl4ssr_chinacompanyip", group: "acl4ssr", url: () => URLS.rulesets.acl4ssr.chinacompanyip(), target: "国内网站", behavior: "classical" },
      { name: "ls_direct", group: "loyalsoldier", url: () => URLS.rulesets.loyalsoldier.direct(), target: "国内网站", behavior: "domain" },
      { name: "ls_cncidr", group: "loyalsoldier", url: () => URLS.rulesets.loyalsoldier.cncidr(), target: "国内网站", behavior: "ipcidr" }
    ],
    preRules: ["PROCESS-NAME,SunloginClient,DIRECT","PROCESS-NAME,AnyDesk,DIRECT"],
    system: {
      "mixed-port": 7890,
      "allow-lan": false,
      "mode": "rule",
      "log-level": "info",
      "unified-delay": true,
      "tcp-concurrent": true,
      "find-process-mode": () => ENV_PROFILE.processMode,
      "geodata-mode": () => ENV_PROFILE.geoMode,
      "geo-auto-update": true,
      "geo-update-interval": 168,
      "sniffer": () => ({
        enable: true,
        "force-dns-mapping": true,
        "parse-pure-ip": true,
        "override-destination": true,
        sniffing: ENV_PROFILE.quicSniff ? ["tls","http","quic"] : ["tls","http"],
        sniff: {
          "TLS": { "ports": [443, 8443, 2053, 2083, 2087, 8081, 8088] },
          "HTTP": { "ports": [80, "8080-8880"] },
          ...(ENV_PROFILE.quicSniff ? { "QUIC": { "ports": [443, 8443] } } : {})
        },
        "force-domain": ["+.v2ex.com", "+.apple.com"],
        "skip-domain": ["+.mijia.com", "+.push.apple.com", "geosite:private"]
      }),
      "profile": { "store-selected": true, "store-fake-ip": true },
      "external-controller": "127.0.0.1:9090",
      "secret": "",
      "external-ui": "ui",
      "geox-url": {
        geoip: () => URLS.geox.geoip(),
        geosite: () => URLS.geox.geosite(),
        mmdb: () => URLS.geox.mmdb(),
        asn: () => URLS.geox.asn()
      }
    },
    dns: {
      "enable": true, "listen": "127.0.0.1:1053", "ipv6": true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
      "prefer-h3": true,
      "use-hosts": true,
      "use-system-hosts": true,
      "respect-rules": false, "cache-algorithm": "arc",
      "fake-ip-filter": ["*.lan","*.localhost","+.srv.nvidia.com","*.msftconnecttest.com","*.msftncsi.com",
        "dns.msftncsi.com","localhost.ptlogin2.qq.com","+.qq.com","+.tencent.com","+.weixin.qq.com",
        "+.xboxlive.com","+.battlenet.com.cn","+.wotgame.cn","+.wggames.cn","+.wowsgame.cn","+.wargaming.net",
        "geosite:cn","geosite:private"],
      "default-nameserver": ["223.5.5.5","119.29.29.29"],
      "nameserver": ["https://doh.pub/dns-query","https://dns.alidns.com/dns-query"],
      "proxy-server-nameserver": ["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query"],
      "nameserver-policy": { "geosite:private": ["system"], "geosite:cn": ["119.29.29.29","223.5.5.5"] },
      "fallback": ["https://1.1.1.1/dns-query","https://dns.quad9.net/dns-query"],
      "fallback-filter": { "geoip": true, "geoip-code": "CN", "domain": ["+.google.com","+.facebook.com","+.youtube.com","+.githubusercontent.com"] }
    }
  };

  const REGION_MAP = Object.freeze({
    "港":"HK","香港":"HK","HK":"HK","Hong Kong":"HK","澳":"MO","澳门":"MO","MO":"MO","Macau":"MO","Macao":"MO",
    "台":"TW","台湾":"TW","TW":"TW","Taiwan":"TW","新":"SG","新加坡":"SG","SG":"SG","Singapore":"SG",
    // v8.6：补上「新西兰/紐西蘭」长键，避免被单字键「新」误判为新加坡（长键在 REGION_MATCHERS 中优先匹配）
    "新西兰":"NZ","紐西蘭":"NZ",
    "日":"JP","日本":"JP","JP":"JP","Japan":"JP","东京":"JP","Osaka":"JP",
    "韩":"KR","韩国":"KR","KR":"KR","Korea":"KR","首尔":"KR",
    "美":"US","美国":"US","US":"US","USA":"US","United States":"US","加":"CA","加拿大":"CA","CA":"CA",
    "英":"GB","英国":"GB","GB":"GB","UK":"GB","德":"DE","德国":"DE","DE":"DE",
    "法":"FR","法国":"FR","FR":"FR","荷":"NL","荷兰":"NL","NL":"NL",
    "澳大":"AU","澳洲":"AU","澳大利亚":"AU","AU":"AU"
  });
  const REGION_KEYS_SORTED = Object.keys(REGION_MAP).sort((a, b) => b.length - a.length);
  const REGION_MATCHERS = REGION_KEYS_SORTED.map((k) => {
    const isAscii = /^[A-Za-z][A-Za-z ]*[A-Za-z]$/.test(k);
    return {
      lower: k.toLowerCase(),
      code: REGION_MAP[k],
      re: isAscii ? new RegExp(`(?:^|[^A-Za-z0-9])${k}(?![A-Za-z0-9])`, "i") : null
    };
  });
  const CONFIG_REGIONS = (Config.regionOptions && Config.regionOptions.regions) || [];
  const kwToReg = (k, flags = "i") => {
    const esc = k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return /^[A-Za-z0-9][A-Za-z0-9 _\-]*$/.test(k)
      ? new RegExp(`(?:^|[^A-Za-z0-9])${esc}(?![A-Za-z0-9])`, flags)
      : new RegExp(esc, flags);
  };

  class AIEngine {
    constructor(statsManager) {
      this._stats = statsManager;
      this._WL = [
        { tier: "BLACK", items: [{ p: /localhost|127\.0\.0\.1|0\.0\.0\.0/i, s: -100 }] },
        { tier: "S", items: [
          { p: /cloudflare|cfcdn/i, s: 10 }, { p: /fastly/i, s: 10 }, { p: /akamai|akam/i, s: 10 },
          { p: /cloudfront|awscloudfront/i, s: 9 }
        ]},
        { tier: "A", items: [
          { p: /amazonaws|aws|elasticbeanstalk/i, s: 8 }, { p: /azure|microsoftazure/i, s: 8 },
          { p: /googlecloud|gcp|googleapis/i, s: 8 }, { p: /digitalocean|do\-cloud/i, s: 7 },
          { p: /vultr/i, s: 7 }, { p: /aliyun|alibabacloud|alicloud/i, s: 7 },
          { p: /tencent|qcloud|myqcloud/i, s: 7 }, { p: /oraclecloud|oci|oracle.*cloud/i, s: 7 },
          { p: /ibmcloud|bluemix|softlayer/i, s: 7 }, { p: /huawei|huaweicloud|myhuaweicloud/i, s: 7 }
        ]},
        { tier: "B", items: [
          { p: /linode|akamai\.(io|net)/i, s: 5 }, { p: /ovh|ovhcloud/i, s: 5 },
          { p: /hetzner|hetznercloud/i, s: 5 }, { p: /scaleway|scw/i, s: 5 },
          { p: /contabo|i3d/i, s: 5 }, { p: /upcloud/i, s: 5 },
          { p: /hosthatch|bandwagon|bwg/i, s: 4 }, { p: /buyvm|frantech/i, s: 4 },
          { p: /dedipath|hostwinds|kamatera/i, s: 4 }
        ]}
      ];
      this._weights = {
        protocols: { hysteria2:15,tuic:15,vless:12,trojan:10,ss:8,vmess:5,ssr:3 },
        posKw: { Premium:5,Pro:4,VIP:3,Elite:4,游戏:3,Game:3,流媒体:2,Streaming:2,解锁:2,Unlock:2,优化:2,Optimized:2,
          IPLC:12,IEPL:12,BGP:10,'CN2 GIA':10,CN2:8,专线:12,直连:6,Direct:6 },
        negKw: { 过期:-100,Expire:-100,Expired:-100,维护:-50,Maintenance:-50,故障:-50,Down:-50,测试:-20,Test:-20,
          备用:-10,Backup:-10,试用:-10,Trial:-10,限速:-15,Limited:-10 },
        regions: { HK:10,MO:10,TW:9,SG:9,JP:8,KR:7,US:6,CA:5,GB:4,DE:4,FR:4,NL:4 },
        cities: { '香港':2,'HK':2,'台北':2,'Taipei':2,'东京':2,'Tokyo':2,'新加坡':2,'Singapore':2,'洛杉矶':2,'Los Angeles':2,'LA':2 }
      };
      this._posReg = Object.entries(this._weights.posKw).map(([k,v]) => ({ re: kwToReg(k), k, v }));
      this._negReg = Object.entries(this._weights.negKw).map(([k,v]) => ({ re: kwToReg(k), k, v }));
      this._cityEntries = Object.entries(this._weights.cities).map(([k,v]) => ({ re: kwToReg(k), v }));
      this._vetoReg = CONSTANTS.RE.VETO; this._latencyReg = CONSTANTS.RE.LATENCY; this._rateReg = CONSTANTS.RE.RATE;
      this._thresholds = CONSTANTS.SCORE; this._regionCache = new Map();
      // 联合预检正则：与逐条循环等价（并集不命中 ⇒ 任何单条都不会命中），1 次测试即可跳过整组逐条匹配
      const union = (list) => new RegExp(list.map(x => x.source).join("|"), "i");
      this._posAny = union(this._posReg.map(x => x.re));
      this._negAny = union(this._negReg.map(x => x.re));
      this._cityAny = union(this._cityEntries.map(x => x.re));
      this._wlAny = union(this._WL.reduce((acc, tier) => acc.concat(tier.items.map(x => x.p)), []));
      this._stabAny = /IPLC|IEPL|专线|内网|BGP|CN2 GIA|CN2-GIA|CN2|GIA|直连|Direct|中转|Relay/i;
    }

    _detectRegion(name) {
      if (!name) return '其他';
      const cached = this._regionCache.get(name);
      if (cached !== undefined) return cached;
      if (this._regionCache.size >= CONSTANTS.SIZE.REGION_CACHE_MAX) {
        let i = 0; const half = CONSTANTS.SIZE.REGION_CACHE_MAX >> 1;
        for (const k of this._regionCache.keys()) { if (i++ >= half) break; this._regionCache.delete(k); }
      }
      const lower = name.toLowerCase();
      for (const m of REGION_MATCHERS) {
        // includes 是必要条件（正则同样要求包含该字面量，忽略大小写），先做廉价预判再决定是否跑正则
        if (!lower.includes(m.lower)) continue;
        if (!m.re || m.re.test(name)) { this._regionCache.set(name, m.code); return m.code; }
      }
      for (const r of CONFIG_REGIONS) {
        if (r && r.regex instanceof RegExp && r.code && reTest(r.regex, name)) { this._regionCache.set(name, r.code); return r.code; }
      }
      this._regionCache.set(name, '其他');
      return '其他';
    }

    _protocolScore(type, proxy) {
      const table = this._weights.protocols;
      let s = hasOwn(table, type) ? (table[type] || 0) : 0;
      if (proxy.tls) s += 2; if (proxy.udp) s += 2;
      if (proxy.sni) s += 1; if (proxy['skip-cert-verify'] === false) s += 1;
      if (proxy.network === 'ws' || proxy.network === 'websocket') s += 1;
      return Math.min(20, s);
    }

    _serverScore(server) {
      if (!server) return -2;
      if (this._wlAny.test(server)) {
        for (const tier of this._WL) { for (const t of tier.items) { if (t.p.test(server)) return t.s; } }
      }
      if (CONSTANTS.RE.IP.test(server)) return -1;
      return 0;
    }

    _stabilityScore(name, port) {
      let ps = (port === 443 || port === 80) ? 2 : CONSTANTS.SAFE_PORTS.has(port) ? 3 : 0;
      let ls = 0;
      if (this._stabAny.test(name)) {
        ls = /IPLC|IEPL|专线|内网/i.test(name) ? 12 : /BGP|CN2 GIA|CN2-GIA/i.test(name) ? 10 :
          /CN2|GIA/i.test(name) ? 8 : /直连|Direct/i.test(name) ? 6 : /中转|Relay/i.test(name) ? 4 : 0;
      }
      return Math.min(15, ps + ls);
    }

    _performanceScore(name, rate) {
      let rs = 0;
      if (rate == null || rate === "") { const m = name.match(this._rateReg); if (m) rate = parseFloat(m[1] || m[2]); }
      else if (typeof rate === "string") rate = parseFloat(rate);
      if (typeof rate === "number" && Number.isFinite(rate)) {
        rs = rate <= 0.1 ? 12 : rate <= 0.2 ? 10 : rate <= 0.5 ? 8 : rate <= 0.8 ? 6 :
          rate <= 1.0 ? 4 : rate <= 1.5 ? -5 : rate <= 2.0 ? -10 : -20;
      }
      let ls = 0;
      const m = name.match(this._latencyReg);
      if (m) { const ms = parseInt(m[1], 10);
        ls = ms < 30 ? 8 : ms < 50 ? 6 : ms < 100 ? 4 : ms < 150 ? 2 : ms < 200 ? 0 : ms < 300 ? -5 : ms < 500 ? -10 : -20;
      }
      return Math.max(-20, Math.min(20, rs + ls));
    }

    _geographyScore(name, code) {
      const regionW = this._weights.regions;
      let s = hasOwn(regionW, code) ? (regionW[code] || 0) : 0;
      if (s < 15 && this._cityAny.test(name)) {
        for (const { re, v } of this._cityEntries) { if (re.test(name)) { s += v; break; } }
      }
      return Math.min(15, s);
    }

    _semanticScore(name) {
      let s = 0;
      if (this._posAny.test(name)) {
        for (const { re, v } of this._posReg) { if (re.test(name)) s += v; }
      }
      if (this._negAny.test(name)) {
        for (const { re, k, v } of this._negReg) {
          if (re.test(name)) { s += v; if (v <= -50) return { score: 0, veto: true, reason: `负面关键词: ${k}` }; }
        }
      }
      return { score: Math.max(-100, Math.min(10, s)), veto: false };
    }

    _dynamicAdjustment(proxy, name, server, type, ctx, code) {
      let adj = 0;
      const stats = this._stats ? this._stats.peek(proxy) : null;
      if (stats) { const now = Date.now(); if (now - stats.lastSeen < CONSTANTS.TIME.DAY) adj += 2; if (stats.successCount > 5) adj += 3; if (stats.failCount > 0) adj -= Math.min(20, stats.failCount * 10); }
      if (ctx.serverCounts && server) { const c = ctx.serverCounts.get(server) || 0; if (c > 10) adj -= 15; else if (c > 5) adj -= 10; else if (c > 3) adj -= 5; }
      if (ctx.regionCounts && ctx.totalNodes) { if (code !== '其他') { const ratio = (ctx.regionCounts.get(code) || 0) / ctx.totalNodes; if (ratio < 0.05) adj += 5; else if (ratio < 0.10) adj += 3; } }
      if (ctx.protocolCounts && ctx.totalNodes && (type === 'hysteria2' || type === 'tuic') && (ctx.protocolCounts.get(type) || 0) / ctx.totalNodes < 0.2) adj += 5;
      return Math.max(-20, Math.min(10, adj));
    }

    scoreComprehensive(proxy, ctx) {
      if (!proxy) return { score: 0, breakdown: {} };
      if (!ctx) ctx = EMPTY_CTX;
      const name = String(proxy.name || ""), type = String(proxy.type || "").toLowerCase(), port = parseInt(proxy.port || 0, 10), server = proxy.server || "";
      if (this._vetoReg.test(name)) return { score: 0, breakdown: { veto: true } };
      const bd = { base:10, protocol:0, performance:0, stability:0, geography:0, server:0, semantic:0, dynamic:0 };
      bd.protocol = this._protocolScore(type, proxy); bd.performance = this._performanceScore(name, proxy.rate);
      bd.stability = this._stabilityScore(name, port); bd.server = this._serverScore(server);
      const sem = this._semanticScore(name);
      if (sem.veto) return { score: 0, breakdown: { veto: true, reason: sem.reason } };
      const code = this._detectRegion(name);
      bd.geography = this._geographyScore(name, code);
      bd.semantic = sem.score; bd.dynamic = this._dynamicAdjustment(proxy, name, server, type, ctx, code);
      const total = bd.base + bd.protocol + bd.performance + bd.stability + bd.geography + bd.server + bd.semantic + bd.dynamic;
      return { score: Math.max(0, total), breakdown: bd };
    }

    score(proxy) { return this.scoreComprehensive(proxy).score; }

    // 单次遍历同时完成上下文统计与快速预筛（原为两次独立遍历，且重复做 String/lowerCase 转换）
    _analyze(proxies) {
      const ctx = { totalNodes: proxies.length, serverCounts: new Map(), regionCounts: new Map(), protocolCounts: new Map() };
      const filtered = [], allowed = CONSTANTS.ALLOWED_PROTOCOLS;
      for (let i = 0; i < proxies.length; i++) {
        const p = proxies[i];
        if (!p || typeof p !== "object") continue;
        const server = p.server || "", type = String(p.type || "").toLowerCase(), name = String(p.name || "");
        if (server) ctx.serverCounts.set(server, (ctx.serverCounts.get(server) || 0) + 1);
        ctx.protocolCounts.set(type, (ctx.protocolCounts.get(type) || 0) + 1);
        const code = this._detectRegion(name); if (code !== '其他') ctx.regionCounts.set(code, (ctx.regionCounts.get(code) || 0) + 1);
        if (this._vetoReg.test(name) || !allowed.has(type)) continue;
        const stats = this._stats && this._stats.peek(p); if (stats && stats.failCount > 3) continue;
        filtered.push(p);
      }
      return { ctx, filtered };
    }
    _smartSample(filtered, sampleSize) {
      if (filtered.length <= sampleSize) return filtered;
      const groups = new Map();
      for (const p of filtered) { const region = this._detectRegion(String(p.name || "")); if (!groups.has(region)) groups.set(region, []); groups.get(region).push(p); }
      const toScore = [], seen = new Set(), total = filtered.length;
      const pickFromPool = (pool, limit) => {
        const copy = [...pool], n = copy.length;
        let taken = 0;
        for (let i = 0; i < n && taken < limit && toScore.length < sampleSize; i++) {
          const j = i + Math.floor(Math.random() * (n - i));
          const p = copy[j]; copy[j] = copy[i];
          const pid = Utils.nodeId(p);
          if (pid && !seen.has(pid)) { toScore.push(p); seen.add(pid); taken++; }
        }
      };
      for (const nodes of groups.values()) {
        if (toScore.length >= sampleSize) break;
        const quota = Math.max(1, Math.floor(sampleSize * (nodes.length / total)));
        pickFromPool(nodes, quota);
      }
      if (toScore.length < sampleSize) pickFromPool(filtered, sampleSize - toScore.length);
      return toScore.slice(0, sampleSize);
    }
    _scoreAndSort(toScore, ctx, minScore = 0) {
      const out = [];
      for (let i = 0; i < toScore.length; i++) {
        const p = toScore[i];
        const stats = this._stats && this._stats.peek(p) || EMPTY_STATS;
        const failCount = (stats.failCount != null ? stats.failCount : 0);
        if (failCount > 3) continue;
        const result = this.scoreComprehensive(p, ctx);
        out.push({ id: Utils.nodeId(p), displayName: String(p.name || ""), score: result.score,
          breakdown: result.breakdown, proxy: p, server: p.server || "", failCount: failCount,
          qualified: result.score >= minScore });
      }
      out.sort((a, b) => b.score - a.score);
      return out;
    }

    _selectNodes(candidates, targetCount, minScore = 0) {
      if (!candidates.length) return null;
      const strict = minScore > 0 && Config.aiOptions && Config.aiOptions.strictMinScore === true;
      const excellent = [], good = [], rest = [];
      for (let i = 0; i < candidates.length; i++) {
        const c = candidates[i];
        if (strict && c.score < minScore) continue;
        if (c.score >= this._thresholds.EXCELLENT) excellent.push(c);
        else if (c.score >= this._thresholds.GOOD) good.push(c);
        else rest.push(c);
      }
      const eligible = strict ? excellent.concat(good, rest) : candidates;
      if (!eligible.length) return null;
      const pool = excellent.length >= targetCount ? excellent :
                   excellent.length + good.length >= targetCount ? excellent.concat(good) : eligible;
      return this._applyDiversityFilter(pool.slice(0, targetCount), targetCount);
    }

    _applyDiversityFilter(nodes, targetCount) {
      if (!Array.isArray(nodes) || !nodes.length) return [];
      targetCount = Math.max(5, targetCount || Math.floor(nodes.length * 0.15));
      try {
        const selected = [], picked = new Set(), seenS = new Map(), seenA = new Map(), seenC = new Map();
        const cluster = (n) => String(n || "").replace(/\d+|[_-]\d+|[A-Za-z]\d+$/g, "").trim();
        for (const item of nodes) {
          if (selected.length >= targetCount) break;
          if (!item || !item.id) continue;
          const asn = item.server && item.server.split('.').slice(-2).join('.') || "0.0", cl = cluster(item.displayName || item.id);
          const sc = seenS.get(item.server) || 0, ac = seenA.get(asn) || 0, cc = seenC.get(cl) || 0;
          if (sc < 2 && ac < 3 && cc < 3) { selected.push(item); picked.add(item.id); if (item.server) seenS.set(item.server, sc+1); seenA.set(asn, ac+1); seenC.set(cl, cc+1); }
        }
        if (selected.length < targetCount && selected.length < nodes.length) {
          for (const item of nodes) { if (selected.length >= targetCount) break; if (item && item.id && !picked.has(item.id)) { selected.push(item); picked.add(item.id); } }
        }
        return selected;
      } catch (e) { Logger.error("AIEngine", `多样性过滤异常: ${e.message}`); return nodes.slice(0, targetCount); }
    }

    // 输入为已评分且按分数降序的候选（复用 _scoreAndSort 的结果，避免应急路径二次全量打分）
    _handleEmergency(candidates, label = "") {
      Logger.warn("AIEngine", `${label} 无节点达到评分阈值，启用应急通道（按分数降序取前 20）`);
      const emg = [];
      for (let i = 0; i < candidates.length && emg.length < 20; i++) {
        if (candidates[i].score > 0) emg.push(candidates[i]);
      }
      return emg.length ? emg : null;
    }
    _runPipeline(proxies, { label, targetCount, sampleSize, minScore = 0 }) {
      const { ctx, filtered } = this._analyze(proxies);
      Logger.info(label, `预筛选: ${proxies.length} → ${filtered.length}`);
      const sampled = this._smartSample(filtered, sampleSize);
      Logger.info(label, `智能采样: ${filtered.length} → ${sampled.length}`);
      const candidates = this._scoreAndSort(sampled, ctx, minScore);
      let qualified = 0;
      for (let i = 0; i < candidates.length; i++) if (candidates[i].qualified) qualified++;
      const selected = this._selectNodes(candidates, targetCount, minScore);
      if (!selected) {
        const emg = this._handleEmergency(candidates, label);
        return emg ? emg.map(n => n.displayName || n.id).filter(Boolean) : filtered.slice(0, 10).map(p => String((p && p.name) || "")).filter(Boolean);
      }
      Logger.info(label, `✅ 筛选完成: ${selected.length} 节点（目标 ${targetCount}，达合格线 ${qualified}）`);
      return selected.map(s => s.displayName || s.id);
    }

    getBestNodes(proxies) {
      if (!proxies || !proxies.length) return [];
      try {
        const total = proxies.length;
        const target = total <= 5 ? total : Math.min(CONSTANTS.TARGET_COUNT.MAX, Math.max(CONSTANTS.TARGET_COUNT.MIN, Math.floor(total * CONSTANTS.TARGET_COUNT.BEST_RATIO)));
        Logger.info("AIEngine", `优选筛选: 总数 ${total}, 目标 ${target}`);
        return this._runPipeline(proxies, { label: "AIEngine", targetCount: target, sampleSize: CONSTANTS.SAMPLE_SIZE.BEST });
      } catch (e) { Logger.error("AIEngine", `筛选异常: ${e.message}`); return proxies.slice(0, 10).map(p => String((p && p.name) || "")).filter(Boolean); }
    }

    getBestNodesForPremiumGroup(proxies) {
      if (!proxies || !proxies.length) { Logger.warn("AIEngine.Premium", "无可用节点"); return []; }
      try {
        Logger.info("AIEngine.Premium", `开始筛选 AI 优选组: ${proxies.length} 节点, 目标 ${CONSTANTS.TARGET_COUNT.PREMIUM}`);
        return this._runPipeline(proxies, { label: "AIEngine.Premium", targetCount: CONSTANTS.TARGET_COUNT.PREMIUM, sampleSize: CONSTANTS.SAMPLE_SIZE.PREMIUM, minScore: CONSTANTS.SCORE.MIN });
      } catch (e) { Logger.error("AIEngine.Premium", `筛选异常: ${e.message}`); return proxies.slice(0, 10).map(p => String((p && p.name) || "")).filter(Boolean); }
    }

    reset() { this._regionCache.clear(); }
  }

  const GLOBAL_STATS = { nodes: new Map() };
  const EMPTY_STATS = Object.freeze({ failCount: 0, successCount: 0, lastSeen: 0 });
  const EMPTY_CTX = Object.freeze({});
  class NodeStatsManager {
    constructor() { this._stats = GLOBAL_STATS.nodes; }
    _hash(proxy) { return proxy ? Utils.nodeId(proxy) : "__empty__"; }
    // v8.6：空表快速返回 null（原实现恒返回 EMPTY_STATS，所有调用方均按 falsy/默认值兜底，语义一致）；
    // 统计表为空是常态，可省掉每个已评分节点的 nodeId 字符串拼接与 Map 查找
    peek(proxy) { if (!this._stats.size) return null; return this._stats.get(this._hash(proxy)) || null; }
    getStats(proxy) {
      const h = this._hash(proxy), hit = this._stats.get(h);
      if (hit) return hit;
      if (this._stats.size >= CONSTANTS.SIZE.STATS_MAX) this.cleanup(CONSTANTS.TIME.DAY * 3, true);
      const fresh = { failCount: 0, successCount: 0, lastSeen: Date.now() };
      this._stats.set(h, fresh);
      return fresh;
    }
    cleanup(maxAge = CONSTANTS.TIME.DAY * 3, forceLimit = false) {
      const now = Date.now(); let count = 0;
      for (const [h,s] of this._stats.entries()) { if (now - s.lastSeen > maxAge) { this._stats.delete(h); count++; } }
      if (forceLimit || this._stats.size > CONSTANTS.SIZE.STATS_MAX) { const entries = [...this._stats.entries()].sort((a,b) => a[1].lastSeen-b[1].lastSeen);
        for (const [h] of entries.slice(0, this._stats.size - CONSTANTS.SIZE.STATS_MAX)) { this._stats.delete(h); count++; } }
      if (count) Logger.info("NodeStats", `清理 ${count} 条过期数据`);
    }
    reset() { this._stats.clear(); }
  }

  class RegionAutoManager {
    constructor() { this._stats = new NodeStatsManager(); this._ai = new AIEngine(this._stats); }
    get stats() { return this._stats; }
    get ai() { return this._ai; }
    discoverRegionsFromProxies(proxies) {
      const regions = (Config.regionOptions && Config.regionOptions.regions) || [], found = new Map();
      const list = Array.isArray(proxies) ? proxies : [];
      // 预先筛出带正则的区域，避免对每个节点重复做 instanceof 判断
      const active = [];
      for (let j = 0; j < regions.length; j++) { const r = regions[j]; if (r && r.regex instanceof RegExp) active.push(r); }
      for (let i = 0; i < list.length; i++) {
        const n = String(list[i] && list[i].name || "").trim(); if (!n) continue;
        for (let j = 0; j < active.length; j++) {
          const r = active[j];
          if (reTest(r.regex, n)) {
            const hit = found.get(r.name);
            if (hit) hit.count++; else found.set(r.name, { r, count: 1 });
            break;
          }
        }
      }
      const out = [];
      for (const { r, count } of found.values()) out.push({ name: r.name, code: r.code, icon: r.icon, regex: r.regex, proxyCount: count });
      return out;
    }
    mergeNewRegions(existing, discovered) {
      if (!discovered || !discovered.length) return existing || [];
      const names = new Set((existing||[]).map(r => r.name)), merged = [...(existing||[])];
      const cap = (Config.regionOptions && Config.regionOptions.maxRegions) || 10;
      let added = 0;
      for (const d of discovered) {
        if (!d || !d.name || names.has(d.name)) continue;
        if (added >= cap) break;
        merged.push({ name: d.name, code: d.code, icon: d.icon, regex: d.regex });
        names.add(d.name); added++;
      }
      return merged;
    }
    buildRegionGroups(cfg, regions) {
      const groups = [], base = Utils.getProxyGroupBase(), proxies = cfg.proxies || [];
      const aiEnabled = !(Config.aiOptions && Config.aiOptions.enable === false);
      const bestIds = aiEnabled ? this.ai.getBestNodesForPremiumGroup(proxies) : [];
      const failoverPool = bestIds.length ? bestIds.slice(0, 30)
        : proxies.map(p => p && p.name).filter(Boolean).slice(0, 30);
      groups.push(
        { ...base, name:"智能优选", type:"select", proxies: bestIds.length ? ["故障转移",...bestIds,"DIRECT"] : ["故障转移","DIRECT"], icon: ICON_VAL(ICONS.Premium) },
        { ...base, name:"手动选择", type:"select", proxies: ["自动选择","智能优选","故障转移","DIRECT"], "include-all":true, icon: ICON_VAL(ICONS.Premium) },
        { ...base, name:"自动选择", type:"url-test", "include-all":true, tolerance:100, icon: ICON_VAL(ICONS.Proxy) },
        { ...base, name:"故障转移", type:"fallback", proxies: failoverPool.length ? Utils.unique([...failoverPool,"DIRECT"]) : ["DIRECT"], icon: ICON_VAL(ICONS.Proxy) },
        { ...base, name:"规则下载", type:"select", proxies: ["故障转移","手动选择","自动选择","DIRECT"], icon: ICON_VAL(ICONS.Download) }
      );
      for (const r of (regions||[])) {
        if (!r || !(r.regex instanceof RegExp)) continue;
        const matched = proxies.filter(p => p && p.name && reTest(r.regex, p.name));
        if (!matched.length) continue;
        const aiNodes = aiEnabled ? this.ai.getBestNodes(matched) : matched.slice(0, 20).map(p => p.name);
        groups.push({ ...base, name:r.name, type:"select", proxies: Utils.unique(["手动选择","自动选择","智能优选",...aiNodes.slice(0,20),"DIRECT"]),
          icon: r.icon ? ICON_VAL(r.icon) : ICONS.WorldMap, "hidden":false, "include-all":false });
      }
      const patterns = (regions||[])
        .filter(r => r && r.regex)
        .map(r => (r.regex instanceof RegExp) ? r.regex.source : Utils.regexToMihomo(r.regex))
        .filter(Boolean);
      const excludeFilter = patterns.length ? `(?i)(?:${patterns.join("|")})` : "";
      groups.push({ ...base, name:"其他节点", type:"select", proxies:["手动选择","自动选择","智能优选","DIRECT"],
        "include-all":true, "exclude-filter":excludeFilter, icon: ICON_VAL(ICONS.WorldMap) });
      return groups;
    }
  }

  class CentralManager {
    constructor() { if (CentralManager._instance) return CentralManager._instance; this._regionMgr = null; this._initialized = false; CentralManager._instance = this; }
    static getInstance() { return CentralManager._instance || (CentralManager._instance = new CentralManager()); }
    get regionAutoManager() { if (!this._regionMgr) this._regionMgr = new RegionAutoManager(); return this._regionMgr; }
    initialize() {
      if (this._initialized) return; this._initialized = true;
      try { this.regionAutoManager.stats.cleanup(); this._regionMgr.ai.reset(); }
      catch (e) { Logger.warn("Central.init", `警告: ${e.message}`); }
      Logger.info("Central.init", `初始化完成 (${ENV_PROFILE.platform})`);
    }
    // 区域判定结果只取决于节点名与静态区域配置，跨次构建保持缓存命中（缓存本身有上限与淘汰）
    processConfiguration(config) { return ConfigBuilder.build(config, this); }
  }

  function createErrorProxy(msg) {
    return { name: `⛔ 脚本错误: ${String(msg).slice(0,50)}`, type: "direct", _error: true, _errorMessage: msg };
  }

  function dedupeRules(rules) {
    if (!Array.isArray(rules) || !rules.length) return Array.isArray(rules) ? rules : [];
    const seen = new Set(), out = [];
    for (const r of rules) {
      if (typeof r !== "string") continue;
      const s = r.trim();
      if (!s || seen.has(s)) continue;
      seen.add(s); out.push(s);
    }
    return out;
  }

  const RULE_TAIL_ARGS = Object.freeze(new Set(["no-resolve", "src", "dst"]));
  function ruleTargetIndex(parts) {
    if (!Array.isArray(parts) || parts.length < 2) return -1;
    const head = String(parts[0]).trim().toUpperCase();
    if (head === "MATCH" || head === "FINAL") return parts.length - 1;
    if (parts.length < 3 || !String(parts[1]).trim()) return -1;
    let i = parts.length - 1;
    while (i > 1 && RULE_TAIL_ARGS.has(String(parts[i]).trim().toLowerCase())) i--;
    return i >= 2 ? i : -1;
  }
  function ruleTarget(rule) {
    if (typeof rule !== "string") return "";
    const parts = rule.split(","), i = ruleTargetIndex(parts);
    return i >= 0 ? String(parts[i]).trim() : "";
  }
  function setRuleTarget(rule, target) {
    if (typeof rule !== "string") return rule;
    const parts = rule.split(","), i = ruleTargetIndex(parts);
    if (i < 0) return rule;
    parts[i] = target;
    return parts.join(",");
  }

  // 必填字段表：外层为 AND，内层为「任一命中即可」；数组字段（如 peers）用 String(v).length 判断是否非空
  const PROXY_REQUIRED = Object.freeze({
    vmess: [["uuid"], ["cipher"]], // alterId 缺省即 0（AEAD 模式），mihomo 不强制；cipher 缺省会被 vmess 客户端判为未知加密
    vless: [["uuid"]],
    trojan: [["password"]],
    ss: [["cipher"], ["password"]],
    ssr: [["cipher"], ["password"], ["protocol"], ["obfs"]],
    hysteria2: [["password"]],
    hysteria: [["auth-str", "auth_str", "auth"]],
    tuic: [["uuid"], ["password"]],
    snell: [["psk"], ["version"]],
    wireguard: [["private-key", "private_key"], ["public-key", "public_key", "peers"]], // 提供 peers 时顶层 public-key 不参与解析
    socks5: [],
    http: []
  });

  const DNS_TAKEOVER_HARD = ["enable", "listen", "ipv6", "enhanced-mode", "fake-ip-range",
    "respect-rules", "cache-algorithm", "default-nameserver", "nameserver",
    "proxy-server-nameserver", "fallback", "fallback-filter"];
  const DNS_TAKEOVER_MERGE = ["nameserver-policy"];
  const DNS_TAKEOVER_UNION = ["fake-ip-filter"];
  const DNS_BOOL_KEYS = ["enable", "ipv6", "respect-rules", "use-hosts", "use-system-hosts", "prefer-h3"];
  const DNS_LIST_KEYS = ["default-nameserver", "nameserver", "proxy-server-nameserver", "fallback"];

  // v8.4：Config.system / Config.dns 的函数字段（hydration）只求值一次并缓存为模板，之后每次构建仅做深拷贝
  let _HYDRATED_SYS = null, _HYDRATED_DNS = null;

  class ConfigBuilder {
    static build(baseConfig, context = null) {
      if (!baseConfig || typeof baseConfig !== "object") { Logger.error("ConfigBuilder", "无效基础配置"); return { proxies:[], rules:["MATCH,手动选择"], "proxy-groups":[{ name:"手动选择", type:"select", proxies:[] }] }; }
      try {
        const cfg = { ...baseConfig };
        try { cfg.proxies = Utils.cloneNodes(baseConfig.proxies); } catch { cfg.proxies = Array.isArray(baseConfig.proxies) ? [...baseConfig.proxies] : []; }
        if (!Array.isArray(cfg.proxies)) cfg.proxies = [];
        cfg.proxies = this._sanitizeProxies(cfg.proxies);
        cfg["proxy-groups"] = [];
        cfg.rules = Array.isArray(baseConfig.rules) ? [...baseConfig.rules] : [];
        if (!this._validate(cfg)) { Logger.warn("ConfigBuilder", "未发现代理/提供商，仍继续构建分组与规则"); this._selfHeal(cfg); }
        this._mergeSystem(cfg);
        const { regionAuto, regions } = this._resolveRegions(cfg, context);
        if (Array.isArray(cfg.proxies)) this._resolveNameCollisions(cfg, (regions||[]).map(r => r && r.name));
        const regionProxyGroups = regionAuto.buildRegionGroups(cfg, regions);
        const regionNames = this._regionNames(regionProxyGroups);
        cfg["proxy-groups"] = this._buildProxyGroups(cfg, regionNames, regionProxyGroups);
        const { rules, ruleProviders } = this._buildRules(cfg);
        cfg.rules = rules; cfg["rule-providers"] = ruleProviders;
        this._hardenProviderPaths(cfg);
        if (Config.autoIntervention) this._finalAudit(cfg);
        return cfg;
      } catch (e) {
        Logger.error("ConfigBuilder", `构建失败: ${e.message}`);
        const fbProxies = Array.isArray(baseConfig.proxies) ? baseConfig.proxies : [];
        const fbNames = fbProxies.slice(0,10).map(p => (p && p.name != null) ? String(p.name) : "").filter(n => n && n !== "手动选择");
        return { ...baseConfig, proxies: fbProxies, rules:["MATCH,手动选择"], "proxy-groups":[{ name:"手动选择", type:"select", proxies: Utils.unique([...fbNames,"DIRECT"]) }] };
      }
    }
    static _selfHeal(cfg) {
      Logger.info("Config.SelfHeal", "补全基础配置");
      cfg.proxies = Array.isArray(cfg.proxies) ? cfg.proxies : []; cfg["proxy-groups"] = Array.isArray(cfg["proxy-groups"]) ? cfg["proxy-groups"] : []; cfg.rules = Array.isArray(cfg.rules) ? cfg.rules : [];
    }
    static _reservedNames() {
      if (!this._reservedCache) {
        const set = new Set([...CONSTANTS.BUILTIN_OUTBOUNDS,
          "手动选择","自动选择","智能优选","故障转移","其他节点","规则下载"]);
        for (const sg of (Config.SERVICE_GROUPS || [])) if (sg && sg.name) set.add(sg.name);
        for (const g of ((Config.common && Config.common.defaultProxyGroups) || [])) if (g && g.name) set.add(g.name);
        for (const r of ((Config.regionOptions && Config.regionOptions.regions) || [])) if (r && r.name) set.add(r.name);
        this._reservedCache = Object.freeze(set);
      }
      return new Set(this._reservedCache);
    }
    static _resolveNameCollisions(cfg, groupNames) {
      const reserved = this._reservedNames(), seen = new Set(), allNames = new Set();
      if (Array.isArray(groupNames)) for (const n of groupNames) if (n) reserved.add(n);
      // v8.6：大写化结果缓存进数组，避免同一批节点被 toUpperCase 两遍（节点数可达上万）
      const entries = [];
      for (const p of cfg.proxies) if (p && p.name) { const u = String(p.name).toUpperCase(); allNames.add(u); entries.push([p, u]); }
      let renamed = 0;
      for (const [p, upper] of entries) {
        const collides = reserved.has(p.name) || CONSTANTS.BUILTIN_OUTBOUNDS.has(upper);
        if (!collides) { seen.add(upper); continue; }
        let n = 1, cand = `${p.name} #${n}`;
        while (reserved.has(cand) || CONSTANTS.BUILTIN_OUTBOUNDS.has(cand.toUpperCase()) || seen.has(cand.toUpperCase()) || allNames.has(cand.toUpperCase())) {
          cand = `${p.name} #${++n}`;
        }
        Logger.warn("ConfigBuilder", `节点名与分组名冲突，已重命名: ${p.name} → ${cand}`);
        p.name = cand;
        const candUpper = cand.toUpperCase();
        seen.add(candUpper); allNames.add(candUpper); renamed++;
      }
      return renamed;
    }
    // v8.6：统一构建「合法出站名」集合（内置出站 + 分组名 + 节点名），供 dialer-proxy / 规则目标 / 订阅规则三处复用
    static _validTargets(cfg) {
      const valid = new Set(CONSTANTS.BUILTIN_OUTBOUNDS);
      if (Array.isArray(cfg["proxy-groups"])) for (const g of cfg["proxy-groups"]) if (g && g.name) valid.add(g.name);
      if (Array.isArray(cfg.proxies)) for (const p of cfg.proxies) if (p && p.name) valid.add(p.name);
      return valid;
    }
    // v8.6：无论是否开启 autoIntervention 终检，订阅携带的 provider path 都要做过界清洗；
    // 正常路径零改动且不产生任何拷贝，仅对越界/非法 path 的条目做浅拷贝替换，避免污染调用方原始对象
    static _hardenProviderPaths(cfg) {
      for (const objKey of ["proxy-providers", "rule-providers"]) {
        const src = cfg[objKey];
        if (!src || typeof src !== "object" || Array.isArray(src)) continue;
        let copy = null;
        for (const k of Object.keys(src)) {
          const v = src[k];
          if (!v || typeof v !== "object" || v.path == null) continue;
          const rawPath = String(v.path);
          let safePath = Utils.safeRelPath(rawPath);
          if (!safePath) {
            const ext = v.format === "mrs" ? "mrs" : v.format === "text" ? "list" : "yaml";
            safePath = Utils.safeFilePath(`${k}.${ext}`);
          }
          if (safePath !== v.path) {
            Logger.warn("Config.Audit", `${objKey}.${k} 的 path 存在越界/非法风险，已规范化: ${rawPath} → ${safePath}`);
            const cv = { ...v };
            cv.path = safePath;
            if (!copy) copy = { ...src };
            safeSetProp(copy, k, cv);
          }
        }
        if (copy) cfg[objKey] = copy;
      }
    }
    static _finalAudit(cfg) {
      if(cfg["allow-lan"]==null) cfg["allow-lan"]=false; if(cfg["mode"]==null) cfg["mode"]="rule"; if(cfg["log-level"]==null) cfg["log-level"]="info";
      // 终检会删除/改写 provider 条目，先浅拷贝一层，避免污染调用方（Verge/FlClash）仍持有的原始 config 子对象
      for (const objKey of ["proxy-providers", "rule-providers"]) {
        const src = cfg[objKey];
        if (!src || typeof src !== "object" || Array.isArray(src)) continue;
        const copy = {};
        for (const k of Object.keys(src)) {
          const v = src[k];
          safeSetProp(copy, k, (v && typeof v === "object" && !Array.isArray(v)) ? { ...v } : v);
        }
        cfg[objKey] = copy;
      }
      const removed = new Set(), removedPP = new Set();
      for (const objKey of ["proxy-providers", "rule-providers"]) {
        const src = cfg[objKey];
        if (!src || typeof src !== "object") continue;
        let clean = null;
        for (const [n,p] of Object.entries(src)) {
          const ptype = (p && typeof p === "object") ? String(p.type || "http").toLowerCase() : "";
          if (isProtoKey(n) || !p || typeof p !== "object" || (ptype === "http" && !(typeof p.url === "string" && p.url.trim()))) {
            Logger.warn("Config.Audit", `移除无效 ${objKey}: ${n}`);
            if (objKey === "rule-providers") removed.add(n); else removedPP.add(n);
            if (!clean) clean = { ...src };
            delete clean[n];
          }
        }
        if (clean) cfg[objKey] = clean;
      }
      if (removedPP.size && Array.isArray(cfg["proxy-groups"])) {
        for (const g of cfg["proxy-groups"]) {
          if (!g || !Array.isArray(g.use)) continue;
          const next = g.use.filter(u => !removedPP.has(u));
          if (next.length !== g.use.length) { Logger.warn("Config.Audit", `分组 ${g.name} 移除悬空 provider 引用`); g.use = next; }
        }
      }
      if (Array.isArray(cfg.rules)) cfg.rules = cfg.rules.filter(r => {
        if (typeof r !== "string") return false;
        const parts = r.split(",");
        if (parts.length < 2) return false;
        if (removed.size && parts[0].trim().toUpperCase() === "RULE-SET" && removed.has(parts[1].trim())) {
          Logger.warn("Config.Audit", `移除悬空规则: ${r}`); return false;
        }
        return true;
      });

      const groupNames = new Set(), nodeNames = new Set(), providerNames = new Set();
      if (Array.isArray(cfg["proxy-groups"])) for (const g of cfg["proxy-groups"]) if (g && g.name) groupNames.add(g.name);
      for (const p of (cfg.proxies||[])) if (p && p.name) nodeNames.add(p.name);
      if (cfg["proxy-providers"] && typeof cfg["proxy-providers"] === "object") for (const k of Object.keys(cfg["proxy-providers"])) providerNames.add(k);
      const BUILTIN_OUT = CONSTANTS.BUILTIN_OUTBOUNDS;
      const hasAnyNode = (Array.isArray(cfg.proxies) && cfg.proxies.length > 0) || providerNames.size > 0;
      // v8.6：dialer-proxy 与规则目标终检共用同一份合法出站名集合，避免对上万节点重复建集
      const validTargets = ConfigBuilder._validTargets(cfg);

      for (const objKey of ["proxy-providers", "rule-providers"]) {
        const src = cfg[objKey];
        if (!src || typeof src !== "object") continue;
        const fallbackProxy = (objKey === "rule-providers" && groupNames.has("规则下载")) ? "规则下载" : "DIRECT";
        for (const [n, p] of Object.entries(src)) {
          if (!p || typeof p !== "object" || p.proxy == null) continue;
          // v8.6：非字符串 proxy（如数字）此前被直接跳过并原样输出，内核会按“出站不存在”拒载；这里统一按字符串校验
          const raw = String(p.proxy).trim();
          if (!raw) { delete p.proxy; continue; }
          const upper = raw.toUpperCase();
          if (BUILTIN_OUT.has(upper)) { p.proxy = upper; continue; }
          if (groupNames.has(raw)) { p.proxy = raw; continue; }
          Logger.warn("Config.Audit", `${objKey}.${n} 的出站组「${raw}」不存在，已兜底为 ${fallbackProxy}`);
          p.proxy = fallbackProxy;
        }
      }

      if (Array.isArray(cfg["proxy-groups"])) {
        for (const g of cfg["proxy-groups"]) {
          if (!g || typeof g !== "object") continue;
          if (Array.isArray(g.proxies)) {
            const before = g.proxies.length;
            const kept = g.proxies.filter(n => {
              if (typeof n !== "string" || !n) return false;
              if (BUILTIN_OUT.has(n) || nodeNames.has(n)) return true;
              if (groupNames.has(n)) return n !== g.name;
              return false;
            });
            g.proxies = kept;
            if (before !== kept.length) Logger.warn("Config.Audit", `分组 ${g.name} 清理无效引用 ${before - kept.length} 条`);
            if (!g.proxies.length) g.proxies = ["DIRECT"];
          }
          if (Array.isArray(g.use)) {
            const next = g.use.filter(u => providerNames.has(u));
            if (next.length !== g.use.length) {
              Logger.warn("Config.Audit", `分组 ${g.name} 移除悬空 proxy-provider`);
              if (next.length) g.use = next; else delete g.use;
            }
          }
          if ((!Array.isArray(g.proxies) || !g.proxies.length) && (!Array.isArray(g.use) || !g.use.length) && (g["include-all"] !== true || !hasAnyNode)) {
            g.proxies = ["DIRECT"];
          }
        }
      }

      // v8.5：修复 dialer-proxy 悬空引用。订阅普遍使用「链式前置」写法（节点上写 dialer-proxy: 🚀 节点选择），
      // v8.4 重建分组时会丢弃订阅原有分组，却没有同步处理节点上的 dialer-proxy，内核会直接以
      // "proxy [x] dialer-proxy [y] not found" 拒绝整份配置（在 FlClash 中表现为配置加载失败、反复报错）。
      if (Array.isArray(cfg.proxies) && cfg.proxies.length) {
        const validDialers = validTargets;
        const dialerFallback = validDialers.has("手动选择") ? "手动选择"
          : validDialers.has("自动选择") ? "自动选择"
          : validDialers.has("故障转移") ? "故障转移" : null;
        let fixedDialer = 0, droppedDialer = 0, dialerSample = "";
        for (const p of cfg.proxies) {
          if (!p || typeof p !== "object") continue;
          const rawDialer = p["dialer-proxy"];
          // v8.6：非字符串 dialer-proxy 统一字符串化后再校验；空白值直接移除（原实现会把空串原样留给内核）
          if (rawDialer == null) continue;
          const target = String(rawDialer).trim();
          if (!target) { delete p["dialer-proxy"]; droppedDialer++; continue; }
          if (validDialers.has(target) && target !== p.name) { p["dialer-proxy"] = target; continue; }
          if (dialerFallback && dialerFallback !== p.name) {
            p["dialer-proxy"] = dialerFallback; fixedDialer++;
            if (!dialerSample) dialerSample = `${p.name} → ${target}`;
          } else {
            delete p["dialer-proxy"]; droppedDialer++;
          }
        }
        if (fixedDialer || droppedDialer) {
          Logger.warn("Config.Audit", `dialer-proxy 悬空修复: 重定向 ${fixedDialer} 条, 移除 ${droppedDialer} 条${dialerSample ? `（示例: ${dialerSample} ⇒ ${dialerFallback}）` : ""}`);
        }
      }

      if (Array.isArray(cfg.rules) && Array.isArray(cfg["proxy-groups"])) {
        const valid = validTargets;
        const fallbackTarget = valid.has("手动选择") ? "手动选择" : (valid.has("DIRECT") ? "DIRECT" : null);
        let fixed = 0, dropped = 0;
        const out = [];
        for (const r of cfg.rules) {
          if (typeof r !== "string" || !r.trim()) continue;
          const tgt = ruleTarget(r);
          if (!tgt || valid.has(tgt) || !fallbackTarget) { if (tgt && !valid.has(tgt) && !fallbackTarget) { dropped++; continue; } out.push(r); continue; }
          out.push(setRuleTarget(r, fallbackTarget)); fixed++;
        }
        if (fixed || dropped) Logger.warn("Config.Audit", `规则目标终检: 重定向 ${fixed} 条, 剔除 ${dropped} 条`);
        cfg.rules = out;
      }
    }
    static _sanitizeProxies(list) {
      if (!Array.isArray(list)) return [];
      const seen = new Set(), out = [];
      let badName = 0, badDup = 0, badField = 0, detail = "";
      for (let i = 0, n = list.length; i < n; i++) {
        const p = list[i];
        const nameStr = p && p.name != null ? String(p.name).trim() : "";
        if (!p || typeof p !== "object" || !nameStr) { badName++; continue; }
        const key = nameStr.toUpperCase();
        if (seen.has(key)) { badDup++; continue; }
        const rawType = String(p.type || "");
        const type = rawType.toLowerCase();
        const serverStr = typeof p.server === "string" ? p.server.trim() : "";
        const portNum = Number(p.port);
        const portOk = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535;
        // v8.5：wireguard（含 AmneziaWG）的合法写法是把 server/port 放在 peers[] 内、顶层不出现这两个字段。
        // v8.4 一律要求顶层 server+port，导致该协议节点被整体误判为“字段残缺”丢弃。
        const peersArr = Array.isArray(p.peers) ? p.peers : null;
        const peersOk = !!(peersArr && peersArr.some((pe) => {
          if (!pe || typeof pe.server !== "string" || !pe.server.trim()) return false;
          const pePort = Number(pe.port);
          return Number.isInteger(pePort) && pePort >= 1 && pePort <= 65535;
        }));
        const endpointOk = type === "wireguard" ? ((serverStr && portOk) || peersOk) : (serverStr && portOk);
        if (!type || !endpointOk) {
          badField++;
          if (badField <= 5) detail += `${badField > 1 ? " / " : ""}${p.name}(缺或非法 type/server/port)`;
          continue;
        }
        // type 已小写，PROTO_PROP_KEYS 为小写原型属性名集合（含 __proto__/constructor/toString 等），与原先的双 hasOwn 等价且更严
        if (PROTO_PROP_KEYS.has(type)) {
          badField++;
          if (badField <= 5) detail += `${badField > 1 ? " / " : ""}${p.name}(非法 type: ${type})`;
          continue;
        }
        const spec = hasOwn(PROXY_REQUIRED, type) ? PROXY_REQUIRED[type] : null;
        let bad = false;
        if (spec && spec.length) {
          let miss = "";
          for (let j = 0; j < spec.length; j++) {
            const alts = spec[j];
            let ok = false;
            for (let a = 0; a < alts.length; a++) {
              const v = p[alts[a]];
              if (v !== undefined && v !== null && String(v).length > 0) { ok = true; break; }
            }
            if (!ok) miss += (miss ? "/" : "") + alts[0];
          }
          if (miss) {
            badField++; bad = true;
            if (badField <= 5) detail += `${badField > 1 ? " / " : ""}${p.name}(缺 ${miss})`;
          }
        }
        if (bad) continue;
        // 规范化名称：统一转为 trim 后的字符串（重名判定已按 trim 后比较；避免 " 手动选择 " 之类绕过保留名冲突检测，
        // 也避免数字/非字符串 name 被内核拒载）
        if (p.name !== nameStr) p.name = nameStr;
        seen.add(key); out.push(p);
      }
      if (badName + badDup + badField > 0) {
        Logger.warn("Config.Sanitize", `节点净化: 保留 ${out.length}/${list.length}（无名 ${badName}, 重名 ${badDup}, 字段残缺 ${badField}${detail ? `；示例: ${detail}` : ""}）`);
      }
      return out;
    }
    static _allocateProviderPath(rawPath, usedPaths) {
      const origPath = String(rawPath);
      if (!usedPaths) return origPath;
      let candidate = origPath;
      const origDot = origPath.lastIndexOf(".");
      let n = 1;
      while (usedPaths.has(candidate.toLowerCase())) {
        candidate = origDot > 0 ? `${origPath.substring(0, origDot)}_${n}${origPath.substring(origDot)}` : `${origPath}_${n}`;
        n++;
      }
      usedPaths.add(candidate.toLowerCase());
      return candidate;
    }
    static _sanitizeProvider(name, p, usedPaths) {
      if (!p || typeof p !== "object") return null;
      const out = { ...p };
      const type = String(out.type || "http").toLowerCase();
      out.type = type;
      if (type === "http" && !(typeof out.url === "string" && out.url.trim())) return null;
      const clean = String(out.url || "").split("?")[0].split("#")[0].toLowerCase();
      const fmt = String(out.format || "").toLowerCase();
      if (!CONSTANTS.PROVIDER_FORMATS.has(fmt)) {
        out.format = clean.endsWith(".mrs") ? "mrs"
          : clean.endsWith(".list") ? "text"
          : "yaml";
        Logger.warn("RuleBuilder", `订阅 provider ${name} 缺/非法 format，按 URL 推断为 ${out.format}`);
      } else out.format = fmt;
      const inferBehavior = () => /ipcidr|cncidr|[._-]ip(\.|_|$)|ip\.list/i.test(String(out.url || "") + name) ? "ipcidr" : "domain";
      const rawBehavior = out.behavior == null ? "" : String(out.behavior).trim();
      const behavior = rawBehavior.toLowerCase();
      if (!rawBehavior) out.behavior = inferBehavior();
      else if (CONSTANTS.PROVIDER_BEHAVIORS.has(behavior)) out.behavior = behavior;
      else {
        out.behavior = inferBehavior();
        Logger.warn("RuleBuilder", `订阅 provider ${name} behavior 非法(${rawBehavior})，已兜底为 ${out.behavior}`);
      }
      if (out.format === "mrs" && out.behavior === "classical") {
        out.behavior = "domain";
        Logger.warn("RuleBuilder", `订阅 provider ${name} 为 mrs 格式（仅支持 domain/ipcidr），behavior 已由 classical 改为 domain`);
      }
      if (type !== "inline") {
        // v8.6：订阅提供的 path 不可信，先做越界清洗（正常相对路径原样保留），清洗后为空则回退为按名称生成的安全文件名
        const safePath = out.path != null ? Utils.safeRelPath(String(out.path)) : "";
        if (!safePath) out.path = Utils.safeFilePath(`${name}.${out.format === "mrs" ? "mrs" : out.format === "text" ? "list" : "yaml"}`);
        else out.path = safePath;
        out.path = ConfigBuilder._allocateProviderPath(out.path, usedPaths);
      }
      return out;
    }
    static _validate(cfg) {
      const pCount = Array.isArray(cfg.proxies) ? cfg.proxies.length : 0;
      const provCount = cfg["proxy-providers"] && typeof cfg["proxy-providers"] === "object" ? Object.keys(cfg["proxy-providers"]).length : 0;
      if (!pCount && !provCount) { Logger.warn("ConfigBuilder", "未发现代理/提供商"); return false; }
      return true;
    }

    static _hydrate(obj, d = 0) {
      if (!obj || typeof obj !== "object" || d > 5) return;
      for (const k in obj) {
        if (!hasOwn(obj, k)) continue;
        if (typeof obj[k] === "function") {
          try {
            const v = obj[k]();
            if (v === null || v === undefined) { delete obj[k]; continue; }
            const tv = typeof v;
            const ok = tv === "string" || (tv === "number" && Number.isFinite(v)) || tv === "boolean" || (tv === "object" && v !== null);
            if (ok) obj[k] = v; else delete obj[k];
          } catch { delete obj[k]; }
        } else if (obj[k] && typeof obj[k] === "object" && !Array.isArray(obj[k])) {
          this._hydrate(obj[k], d + 1);
        }
      }
    }
    static _applyDnsPolicy(merged, policy) {
      if (!merged || typeof merged !== "object") return merged;
      if (!policy || typeof policy !== "object") return merged;
      const out = { ...merged };
      for (let i = 0; i < DNS_TAKEOVER_HARD.length; i++) {
        const k = DNS_TAKEOVER_HARD[i];
        if (policy[k] !== undefined) out[k] = Utils.deepClone(policy[k]);
      }
      for (let i = 0; i < DNS_TAKEOVER_MERGE.length; i++) {
        const k = DNS_TAKEOVER_MERGE[i], pv = policy[k];
        if (!isPlainObject(pv)) continue;
        out[k] = Object.assign({}, isPlainObject(out[k]) ? out[k] : {}, pv);
      }
      for (let i = 0; i < DNS_TAKEOVER_UNION.length; i++) {
        const k = DNS_TAKEOVER_UNION[i], pv = policy[k];
        if (!Array.isArray(pv)) continue;
        out[k] = Utils.unique([...pv, ...(Array.isArray(out[k]) ? out[k] : [])]);
      }
      for (let i = 0; i < DNS_BOOL_KEYS.length; i++) {
        const k = DNS_BOOL_KEYS[i], v = out[k];
        if (typeof v !== "string") continue;
        const s = v.trim().toLowerCase();
        if (s === "true") out[k] = true; else if (s === "false") out[k] = false; else delete out[k];
      }
      for (let i = 0; i < DNS_LIST_KEYS.length; i++) {
        const k = DNS_LIST_KEYS[i], v = out[k];
        if (typeof v !== "string") continue;
        out[k] = v.trim() ? [v.trim()] : [];
      }
      return out;
    }

    static _mergeSystem(cfg) {
      try {
        if (Config.system && typeof Config.system === "object") {
          if (!_HYDRATED_SYS) { const t = Utils.deepClone(Config.system); this._hydrate(t); _HYDRATED_SYS = t; }
          const sys = Utils.deepClone(_HYDRATED_SYS);
          for (const k in sys) {
            if (!hasOwn(sys, k)) continue;
            const a = cfg[k], b = sys[k];
            if (isPlainObject(b)) {
              if (isPlainObject(a)) cfg[k] = Utils.deepClone(a);
              else if (a != null) delete cfg[k];
            }
          }
          Utils.mergeDefaults(cfg, sys);
          const forceKeys = Array.isArray(Config.systemForceKeys) ? Config.systemForceKeys : [];
          for (const k of forceKeys) {
            if (hasOwn(sys, k) && sys[k] !== undefined) cfg[k] = sys[k];
          }
        }
        if (Config.dns && typeof Config.dns === "object") {
          if (!_HYDRATED_DNS) { const t = Utils.deepClone(Config.dns); this._hydrate(t); _HYDRATED_DNS = t; }
          const dnsObj = Utils.deepClone(_HYDRATED_DNS);
          const userDns = isPlainObject(cfg.dns) ? Utils.deepClone(cfg.dns) : {};
          cfg.dns = this._applyDnsPolicy(Utils.mergeDefaults(userDns, dnsObj), dnsObj);
        }
      } catch (e) { Logger.warn("Config.MergeSystem", e.message || e); }
    }
    static _resolveRegions(cfg, context) {
      const regionAuto = (context && context.regionAutoManager) || new RegionAutoManager();
      let regions = (Config.regionOptions && Config.regionOptions.regions) || [];
      if ((Config.regionOptions && Config.regionOptions.autoDiscover) || Config.autoIntervention) {
        try { regions = regionAuto.mergeNewRegions(regions, regionAuto.discoverRegionsFromProxies(cfg.proxies||[])); }
        catch (e) { Logger.warn("Config.RegionDiscover", e.message || e); }
      }
      // 兼容字符串形式的自定义区域正则（如 "/香港|HK/i"）：统一转为 RegExp；无法编译的保留原值，后续按无效跳过
      let hasStringRegex = false;
      for (let i = 0; i < regions.length; i++) if (regions[i] && typeof regions[i].regex === "string") { hasStringRegex = true; break; }
      if (hasStringRegex) {
        regions = regions.map(r => {
          if (!r || typeof r.regex !== "string") return r;
          try { return Object.assign({}, r, { regex: new RegExp(Utils.regexToMihomo(r.regex), "i") }); } catch { return r; }
        });
      }
      return { regionAuto, regions };
    }
    static _regionNames(groups) { try { return Utils.unique(groups.map(g => g && g.name).filter(Boolean)); } catch { return []; } }

    static _buildProxyGroups(cfg, regionNames, regionGroups) {
      const base = Utils.getProxyGroupBase(), groups = [];
      const coreGroups = ["手动选择","自动选择","智能优选"];
      const coreSet = new Set(coreGroups), regionSet = new Set(regionNames);
      for (const sg of (Config.SERVICE_GROUPS||[])) { if (!sg || !sg.name) continue;
        const sgProxies = Utils.unique([...coreGroups, ...(sg.proxiesOrder||[]).filter(p => !coreSet.has(p) && !regionSet.has(p)), ...regionNames, "DIRECT"]);
        groups.push({ ...base, name:sg.name, type:"select", proxies: sgProxies, icon: ICON_VAL(sg.icon) }); }
      for (const g of (Config.common && Config.common.defaultProxyGroups||[])) { if (!g || !g.name) continue;
        groups.push({ ...base, name:g.name, type:"select", proxies: Utils.unique(g.proxies||[]), icon: ICON_VAL(g.icon) }); }
      if (regionGroups.length) groups.push(...regionGroups);
      const finalGroups = [], seen = new Set();
      for (const g of groups) { if (!seen.has(g.name)) { finalGroups.push(g); seen.add(g.name); } }
      const order = ["手动选择","自动选择","智能优选"], orderSet = new Set(order);
      const byName = new Map();
      for (const g of finalGroups) byName.set(g.name, g);
      const ordered = [];
      for (const n of order) { const g = byName.get(n); if (g) ordered.push(g); }
      for (const g of finalGroups) if (!orderSet.has(g.name)) ordered.push(g);
      Logger.info("ProxyGroups", `构建完成: ${ordered.length} 分组`);
      return ordered;
    }

    static _buildRules(cfg) {
      const ruleProviders = {}, opts = Config.ruleOptions || {}, sp = Utils.safeFilePath;
      const _wantProxy = String(opts.ruleProviderProxy == null ? "" : opts.ruleProviderProxy).trim();
      const _groupNameSet = new Set(((cfg && cfg["proxy-groups"]) || [])
        .map(g => g && g.name).filter(Boolean));
      const _builtinOut = CONSTANTS.BUILTIN_OUTBOUNDS;
      let providerProxy = _wantProxy;
      if (_wantProxy) {
        const upper = _wantProxy.toUpperCase();
        if (_builtinOut.has(upper)) {
          providerProxy = upper;
        } else if (!_groupNameSet.has(_wantProxy)) {
          Logger.warn("RuleBuilder", `规则集出站组「${_wantProxy}」不存在，已兜底为 DIRECT`);
          providerProxy = "DIRECT";
        }
      }
      const usedPaths = new Set();
      const addProvider = (name, url, behavior = "classical", fmt = null) => {
        if (!url || !name || isProtoKey(name) || hasOwn(ruleProviders, name)) return;
        if (typeof url !== "string") url = String(url);
        const clean = url.split("?")[0].split("#")[0].toLowerCase();
        const isMRS = clean.endsWith(".mrs"), isYaml = clean.endsWith(".yaml") || clean.endsWith(".yml");
        const explicitFmt = (fmt === "mrs" || fmt === "yaml" || fmt === "text") ? fmt : null;
        const format = isMRS ? "mrs" : (explicitFmt || ((isYaml || clean.endsWith(".txt")) ? "yaml" : "text"));
        // v8.6：mrs 支持 domain / ipcidr 两种 behavior，仅 classical 需要降级为 domain（原实现会把 ipcidr 误改成 domain）
        const finalBehavior = (format === "mrs" && behavior === "classical") ? "domain" : behavior;
        const ext = format === "mrs" ? "mrs" : format === "yaml" ? "yaml" : "list";
        const path = ConfigBuilder._allocateProviderPath(sp(`${name}.${ext}`), usedPaths);
        const provider = { type:"http", interval:86400, behavior: finalBehavior, format, url, path };
        // v8.6：出站组为空字符串时不写 proxy 字段（原实现输出 proxy: "" 会被内核判为出站不存在）
        if (providerProxy) provider.proxy = providerProxy;
        ruleProviders[name] = provider;
      };
      try {
        const secPrivate = [], secPre = [], secReject = [], secService = [],
              secCnDirect = [], secInherited = [], secPost = [], secMatch = [];
        secPrivate.push("GEOSITE,private,DIRECT", "GEOIP,private,DIRECT,no-resolve");
        for (const r of (Config.preRules||[])) { if (typeof r === "string" && r.trim()) secPre.push(r); }
        const rejectSets = [
          ["acl4ssr_ban", () => URLS.rulesets.acl4ssr.ban(), opts.acl4ssr, "classical"],
          ["acl4ssr_banprogramad", () => URLS.rulesets.acl4ssr.banprogramad(), opts.acl4ssr, "classical"],
          ["anti_ad", () => URLS.rulesets.anti_ad(), opts.anti_ad, "domain"],
          ["ls_reject", () => URLS.rulesets.loyalsoldier.reject(), opts.loyalsoldier, "domain"]
        ];
        for (const [n,getU,en,beh] of rejectSets) { if (en !== false) { const u = getU(); if (u) { addProvider(n,u,beh||"classical"); secReject.push(`RULE-SET,${n},REJECT`); } } }
        if (opts.blackmatrix7 !== false) { for (const t of ["advertising","privacy","hijacking"]) { const url = URLS.rulesets.blackmatrix7[t](); if (url) { addProvider(`bm7_${t}`, url, BM7_BEHAVIOR[t] || "domain"); secReject.push(`RULE-SET,bm7_${t},REJECT`); } } }

        // 服务组：第一轮完成 id→组 映射 + provider 注册，第二轮按序生成服务规则（保证 provider 先注册，输出顺序不变）
        const serviceGroups = Config.SERVICE_GROUPS || [];
        const svcToGroup = new Map();
        for (const sg of serviceGroups) {
          const svcs = sg.services || [];
          for (const svc of svcs) {
            if (!svc || !svc.id) continue;
            svcToGroup.set(svc.id, sg.name);
            if (opts[svc.id] === false) continue;
            const rp = svc.ruleProvider;
            if (rp && rp.name && !hasOwn(ruleProviders, rp.name)) {
              const url = typeof rp.url === "function" ? rp.url() : rp.url;
              if (url) addProvider(rp.name, url, rp.behavior || "domain", rp.format || (url.endsWith(".yaml") ? "yaml" : null));
            }
          }
        }
        for (const sg of serviceGroups) {
          const svcs = sg.services || [];
          for (const svc of svcs) {
            if (!svc || !svc.id || opts[svc.id] === false || !svc.rule) continue;
            const grp = svcToGroup.get(svc.id) || "手动选择";
            const rulesOfSvc = Array.isArray(svc.rule) ? svc.rule : [svc.rule];
            for (const rule of rulesOfSvc) {
              const parts = rule.split(",");
              if (parts.length < 2) continue;
              if (parts[0].trim().toUpperCase() === "RULE-SET" && !hasOwn(ruleProviders, parts[1].trim())) {
                Logger.warn("RuleBuilder", `跳过规则（provider 未注册）: ${rule}`);
                continue;
              }
              secService.push(setRuleTarget(rule, grp));
            }
          }
        }

        // 核心国内规则集：一次遍历完成 provider 注册与 RULE-SET 规则生成（原为两轮遍历）
        for (const cs of (Config.coreSets||[])) {
          if (cs.group && opts[cs.group] === false) continue;
          const u = typeof cs.url === "function" ? cs.url() : cs.url;
          if (u) addProvider(cs.name, u, cs.behavior || "classical");
          if (cs.target && hasOwn(ruleProviders, cs.name)) secCnDirect.push(`RULE-SET,${cs.name},${cs.target}`);
        }
        secCnDirect.push("GEOSITE,cn,国内网站", "GEOIP,cn,国内网站,no-resolve");

        if (cfg && cfg["rule-providers"] && typeof cfg["rule-providers"] === "object") {
          let provDropped = 0;
          for (const k of Object.keys(cfg["rule-providers"])) {
            if (hasOwn(ruleProviders, k)) continue;
            if (isProtoKey(k)) {
              provDropped++; if (provDropped <= 3) Logger.warn("RuleBuilder", `剔除非法订阅 provider 名: ${k}`);
              continue;
            }
            const fixed = ConfigBuilder._sanitizeProvider(k, cfg["rule-providers"][k], usedPaths);
            if (fixed) ruleProviders[k] = fixed;
            else { provDropped++; if (provDropped <= 3) Logger.warn("RuleBuilder", `剔除无效订阅 provider: ${k}`); }
          }
          if (provDropped) Logger.warn("RuleBuilder", `订阅 provider 剔除合计 ${provDropped} 个`);
        }
        const inherited = Array.isArray(cfg.rules) ? cfg.rules : [];
        const knownTargets = ConfigBuilder._validTargets(cfg);
        const redirectTarget = knownTargets.has("手动选择") ? "手动选择" : "DIRECT";
        const redirectSamples = []; let redirected = 0, droppedByProvider = 0, droppedInvalid = 0;
        for (const r of inherited) {
          if (typeof r !== "string") continue;
          const t = r.trim(); if (!t) continue;
          if (/^(?:MATCH|FINAL)(?:,|\s*$)/i.test(t)) continue;
          const rpParts = t.split(",");
          if (rpParts.length >= 2 && rpParts[0].trim().toUpperCase() === "RULE-SET") {
            const pid = (rpParts[1] || "").trim();
            if (!pid || !hasOwn(ruleProviders, pid)) { droppedByProvider++; continue; }
          }
          const tgt = ruleTarget(t);
          if (!tgt) { droppedInvalid++; continue; }
          if (!knownTargets.has(tgt)) {
            redirected++;
            if (redirectSamples.length < 5) redirectSamples.push(`${tgt}→${redirectTarget}`);
            secInherited.push(setRuleTarget(t, redirectTarget));
          } else secInherited.push(t);
        }
        if (redirected || droppedByProvider || droppedInvalid) Logger.warn("RuleBuilder", `订阅规则适配: 目标组缺失重定向 ${redirected} 条${redirectSamples.length?`(示例: ${redirectSamples.join(" / ")})`:``}，provider 缺失丢弃 ${droppedByProvider} 条${droppedInvalid ? `，非法规则丢弃 ${droppedInvalid} 条` : ""}`);

        for (const r of (Config.common && Config.common.postRules||[])) if (typeof r === "string" && r.trim()) secPost.push(r);
        secMatch.push("MATCH,手动选择");

        const deduped = dedupeRules([].concat(secPrivate, secPre, secReject, secService, secCnDirect, secInherited, secPost, secMatch));
        Logger.info("RuleBuilder", `构建完成: ${deduped.length} 规则(继承订阅 ${secInherited.length} 条), ${Object.keys(ruleProviders).length} 规则集`);
        return { rules: deduped, ruleProviders };
      } catch (e) { Logger.error("RuleBuilder", `规则构建失败: ${e.message}`); return { rules:["MATCH,手动选择"], ruleProviders:{} }; }
    }
  }

  Logger.info("Script", `Mihomo 节点池覆写脚本 ${ENV_PROFILE.version} 加载完成 - 环境: ${ENV_PROFILE.platform}`);

  function main(config) {
    const startTime = Date.now();
    if (!config || typeof config !== "object") { Logger.warn("Main", "无效配置"); return config; }
    try {
      const proxyCount = Array.isArray(config.proxies) ? config.proxies.length : 0;
      if (proxyCount > CONSTANTS.MAX_INPUT_PROXIES) {
        Logger.error("Main", `代理数量 ${proxyCount} 超过上限 ${CONSTANTS.MAX_INPUT_PROXIES}，已截断前 ${CONSTANTS.MAX_INPUT_PROXIES} 个节点后继续处理`);
        config = { ...config, proxies: config.proxies.slice(0, CONSTANTS.MAX_INPUT_PROXIES) };
      }
    } catch { /* 忽略检查失败 */ }
    try {
      const central = CentralManager.getInstance();
      central.initialize();
      const result = central.processConfiguration(config);
      const elapsed = Date.now() - startTime;
      if (elapsed > 5000) Logger.warn("Main", `耗时过长: ${elapsed}ms`);
      else Logger.info("Main", `处理完成，耗时 ${elapsed}ms`);
      return (result && typeof result === "object") ? result : config;
    } catch (e) {
      Logger.error("Main", `处理失败: ${e.message}`);
      try {
        const fallback = { ...config };
        fallback.proxies = Array.isArray(config.proxies) ? [...config.proxies] : [];
        fallback.proxies.unshift(createErrorProxy(e && e.message || "未知错误"));
        if (!Array.isArray(fallback["proxy-groups"]) || !fallback["proxy-groups"].length) {
          fallback["proxy-groups"] = [{ name: "手动选择", type: "select", proxies: Utils.unique([...fallback.proxies.slice(0, 10).map(p => (p && p.name) || p).filter(n => typeof n === "string" && n && n !== "手动选择"), "DIRECT"]) }];
        }
        if (!Array.isArray(fallback.rules) || !fallback.rules.length) fallback.rules = ["MATCH,手动选择"];
        return fallback;
      } catch { return config; }
    }
  }

  root.main = main;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { main };
  }
  return { main };
})();
